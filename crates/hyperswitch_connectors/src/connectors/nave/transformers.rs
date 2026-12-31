//! Nave Negocios (Banco Galicia), Argentina. ARS only.
//!
//! Two kinds of charge:
//!
//! - **Card** (`POST /payments`): charged at once. The answer is HTTP 200 for a rejection too, so
//!   only `status.name` decides.
//! - **Payment request** (`POST /payment_requests/...`): Checkout (Nave's hosted page), QR and
//!   Nave Point. It is created first and paid later by the customer, who can retry a rejected
//!   card on it. The payment made for it has an id of its own, stored on the attempt once a sync
//!   shows it (`nave_payment_id`): refunds need that id, never the one of the payment request.
//!
//! Notifications carry no status and no signature, so they only trigger a read.

use common_enums::enums;
use common_utils::{
    date_time,
    errors::CustomResult,
    pii::Email,
    request::Method,
    types::{MinorUnit, StringMajorUnit, StringMajorUnitForConnector},
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    payment_method_data::{Card, PaymentMethodData, WalletData},
    router_data::{
        AccessToken, ConnectorAuthType, ConnectorReportedActivity, ConnectorReportedDispute,
        ConnectorReportedRefund, ConnectorResponseData, ErrorResponse, RouterData,
    },
    router_flow_types::{
        payments::PSync,
        refunds::{Execute, RSync},
    },
    router_request_types::{PaymentsSyncData, RefundsData, ResponseId},
    router_response_types::{PaymentsResponseData, RedirectForm, RefundsResponseData},
    types::{
        PaymentsAuthorizeRouterData, PaymentsCancelRouterData, PaymentsSyncRouterData,
        RefundsRouterData,
    },
};
use hyperswitch_interfaces::{
    consts::{NO_ERROR_CODE, NO_ERROR_MESSAGE},
    errors,
};
use hyperswitch_masking::{PeekInterface, Secret};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::{
    types::ResponseRouterData,
    utils::{
        convert_back_amount_to_minor_units, get_unimplemented_payment_method_error_message,
        keep_stored_metadata, merge_connector_scoped_metadata, merge_receipt_into_metadata,
        CardData, PhoneDetailsData, QrImage, ReceiptMetadata, RouterData as _,
    },
};

const NAVE_CONNECTOR_NAME: &str = "Nave";
const NAVE_METADATA_SCOPE: &str = "nave";

pub const ACCESS_TOKEN_PATH: &str = "/security-ms/api/security/auth0/b2b/m2msPrivate";
/// The audience of every Integrations token, in the sandbox too.
const ACCESS_TOKEN_AUDIENCE: &str = "https://api.ranty.io/integrations";
/// Used when Nave sends no readable lifetime. The token is spent at once anyway.
const DEFAULT_ACCESS_TOKEN_SECONDS: i64 = 60;

pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// Longest `external_payment_id` and `idempotency-key` Nave accepts.
const EXTERNAL_ID_MAX_LENGTH: usize = 36;
/// Nave documents no limit for a product's texts. They are shown on the checkout and on the
/// terminal, so they are kept short.
const PRODUCT_TEXT_MAX_LENGTH: usize = 100;
const DEFAULT_PRODUCT_TEXT: &str = "Pago";

/// The same card charge is still being processed (HTTP 409).
pub const LOCK_IN_PROGRESS_CODE: &str = "LOCK_IN_PROGRESS";
/// Refund errors that do not say whether the money was returned.
const UNCERTAIN_REFUND_CODES: [&str; 3] = [
    "IDEMPOTENCY_IN_PROGRESS",
    "REFUND_TIMEOUT_PUNKU",
    "UNKNOWN_VERIFICATION_STATUS",
];
/// The router keeps a refund pending on a 5xx, and fails it on any other error.
const UNCERTAIN_REFUND_STATUS_CODE: u16 = 504;

/// How old a listed refund may be and still be the one just asked for. An older one of the same
/// amount is another refund: taking it would confirm money that was never returned.
const NEW_REFUND_MAX_AGE: time::Duration = time::Duration::minutes(2);

/// Attempt metadata key: which kind of payment request the attempt created.
const REQUEST_TYPE_KEY: &str = "nave_request_type";
/// Attempt metadata key: the id of the payment, once Nave has one.
const PAYMENT_ID_KEY: &str = "nave_payment_id";
const POINT_REQUEST_TYPE: &str = "point";

/// Reported when Nave says a payment held as charged was reversed: it lists no refund for it.
const REVERSAL_REFUND_ID_PREFIX: &str = "reversal_";

pub struct NaveRouterData<T> {
    pub amount: StringMajorUnit,
    pub router_data: T,
}

impl<T> From<(StringMajorUnit, T)> for NaveRouterData<T> {
    fn from((amount, router_data): (StringMajorUnit, T)) -> Self {
        Self {
            amount,
            router_data,
        }
    }
}

// ============================================================================
// Lenient parsing: a field Nave sends with another type must not lose a payment's status
// ============================================================================

fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.trim().to_string()).filter(|text| !text.is_empty()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn lenient_text<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Value>::deserialize(deserializer)?
        .as_ref()
        .and_then(value_text))
}

/// A nested value of another shape is left out on its own.
fn lenient_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Ok(Option::<Value>::deserialize(deserializer)?
        .and_then(|value| serde_json::from_value(value).ok()))
}

fn metadata_text<'a>(metadata: Option<&'a Value>, key: &str) -> Option<&'a str> {
    metadata?
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

// ============================================================================
// Auth and account configuration
// ============================================================================

/// `BodyKey { api_key, key1 }`: `api_key` is the client secret and `key1` the client id.
pub struct NaveAuthType {
    pub client_id: Secret<String>,
    pub client_secret: Secret<String>,
}

impl TryFrom<&ConnectorAuthType> for NaveAuthType {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth_type {
            ConnectorAuthType::BodyKey { api_key, key1 }
                if !api_key.peek().trim().is_empty() && !key1.peek().trim().is_empty() =>
            {
                Ok(Self {
                    client_id: Secret::new(key1.peek().trim().to_string()),
                    client_secret: Secret::new(api_key.peek().trim().to_string()),
                })
            }
            _ => Err(errors::ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

/// What the merchant connector account declares in its metadata. Nave gives one POS ID per
/// online store, printed QR and terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaveAccountConfig {
    /// The online store: Checkout, direct cards and dynamic QR.
    pub pos_id: String,
    /// A printed QR. With it a QR payment is charged on that QR; without it Nave issues a new
    /// QR per payment.
    pub qr_pos_id: Option<String>,
    /// The Nave Point terminal.
    pub point_pos_id: Option<String>,
}

fn account_text(
    metadata: Option<&Value>,
    key: &str,
    config: &'static str,
) -> CustomResult<Option<String>, errors::ConnectorError> {
    match metadata.and_then(|metadata| metadata.get(key)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            Ok(Some(value.trim().to_string()).filter(|value| !value.is_empty()))
        }
        Some(_) => Err(errors::ConnectorError::InvalidConnectorConfig { config }.into()),
    }
}

impl TryFrom<&Option<common_utils::pii::SecretSerdeValue>> for NaveAccountConfig {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        metadata: &Option<common_utils::pii::SecretSerdeValue>,
    ) -> Result<Self, Self::Error> {
        const POS_ID_CONFIG: &str = "metadata.pos_id (the POS ID of the online store)";
        let metadata = metadata.as_ref().map(|metadata| metadata.peek());
        Ok(Self {
            pos_id: account_text(metadata, "pos_id", POS_ID_CONFIG)?.ok_or(
                errors::ConnectorError::InvalidConnectorConfig {
                    config: POS_ID_CONFIG,
                },
            )?,
            qr_pos_id: account_text(metadata, "qr_pos_id", "metadata.qr_pos_id (text)")?,
            point_pos_id: account_text(metadata, "point_pos_id", "metadata.point_pos_id (text)")?,
        })
    }
}

// ============================================================================
// Access token
// ============================================================================

#[derive(Debug, Serialize)]
pub struct NaveAccessTokenRequest {
    client_id: Secret<String>,
    client_secret: Secret<String>,
    audience: &'static str,
}

impl TryFrom<&ConnectorAuthType> for NaveAccessTokenRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        let auth = NaveAuthType::try_from(auth_type)?;
        Ok(Self {
            client_id: auth.client_id,
            client_secret: auth.client_secret,
            audience: ACCESS_TOKEN_AUDIENCE,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveAccessTokenResponse {
    pub access_token: Secret<String>,
    /// Seconds. The docs show a number, and a string in one example.
    #[serde(default, deserialize_with = "lenient_text")]
    pub expires_in: Option<String>,
}

impl<F, T> TryFrom<ResponseRouterData<F, NaveAccessTokenResponse, T, AccessToken>>
    for RouterData<F, T, AccessToken>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<F, NaveAccessTokenResponse, T, AccessToken>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(AccessToken {
                token: item.response.access_token,
                expires: item
                    .response
                    .expires_in
                    .and_then(|seconds| seconds.parse().ok())
                    .unwrap_or(DEFAULT_ACCESS_TOKEN_SECONDS),
            }),
            ..item.data
        })
    }
}

// ============================================================================
// What a payment charges with
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaveRequestKind {
    /// Nave's hosted page.
    Checkout,
    /// A QR issued for this payment.
    DynamicQr,
    /// The merchant's printed QR.
    StaticQr,
    /// A Nave Point terminal.
    Point,
}

impl NaveRequestKind {
    fn path(self) -> &'static str {
        match self {
            // Nave issues the page and a QR for the same payment request.
            Self::Checkout | Self::DynamicQr => "/payment_requests/ecommerce",
            Self::StaticQr => "/payment_requests/static_qr",
            Self::Point => "/payment_requests/smart_pos",
        }
    }

    fn request_type(self) -> &'static str {
        match self {
            Self::Checkout => "checkout",
            Self::DynamicQr | Self::StaticQr => "qr",
            Self::Point => POINT_REQUEST_TYPE,
        }
    }

    /// How long the customer has to pay. Nave's default is a week, during which a forgotten
    /// charge could still be paid.
    fn duration_seconds(self) -> i64 {
        match self {
            Self::Checkout => 30 * 60,
            Self::DynamicQr | Self::StaticQr | Self::Point => 10 * 60,
        }
    }

    fn pos_id(self, account: &NaveAccountConfig) -> String {
        match self {
            Self::Checkout | Self::DynamicQr => None,
            Self::StaticQr => account.qr_pos_id.clone(),
            Self::Point => account.point_pos_id.clone(),
        }
        .unwrap_or_else(|| account.pos_id.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NaveCharge {
    Card,
    PaymentRequest(NaveRequestKind),
}

impl NaveCharge {
    pub fn path(self) -> &'static str {
        match self {
            Self::Card => "/payments",
            Self::PaymentRequest(kind) => kind.path(),
        }
    }

    pub fn is_point(self) -> bool {
        self == Self::PaymentRequest(NaveRequestKind::Point)
    }

    fn new(
        payment_method_data: &PaymentMethodData,
        connector_meta_data: &Option<common_utils::pii::SecretSerdeValue>,
    ) -> CustomResult<Self, errors::ConnectorError> {
        match payment_method_data {
            PaymentMethodData::Card(_) => Ok(Self::Card),
            PaymentMethodData::Wallet(WalletData::NaveCheckout {}) => {
                Ok(Self::PaymentRequest(NaveRequestKind::Checkout))
            }
            PaymentMethodData::Wallet(WalletData::NaveQr {}) => {
                let account = NaveAccountConfig::try_from(connector_meta_data)?;
                Ok(Self::PaymentRequest(if account.qr_pos_id.is_some() {
                    NaveRequestKind::StaticQr
                } else {
                    NaveRequestKind::DynamicQr
                }))
            }
            PaymentMethodData::Wallet(WalletData::NavePoint {}) => {
                Ok(Self::PaymentRequest(NaveRequestKind::Point))
            }
            _ => Err(errors::ConnectorError::NotImplemented(
                get_unimplemented_payment_method_error_message(NAVE_CONNECTOR_NAME),
            )
            .into()),
        }
    }
}

impl TryFrom<&PaymentsAuthorizeRouterData> for NaveCharge {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &PaymentsAuthorizeRouterData) -> Result<Self, Self::Error> {
        Self::new(&item.request.payment_method_data, &item.connector_meta_data)
    }
}

/// Whether only Nave's answer to the creation lets the customer pay this charge: the checkout
/// page and the QR issued for a payment are known from that answer alone, so without it nobody
/// can pay. It is not so for a card, which may have been charged, nor for a printed QR or a
/// terminal, which may be showing the amount already.
pub fn is_payable_only_with_the_answer(
    payment_method_data: &PaymentMethodData,
    connector_meta_data: &Option<common_utils::pii::SecretSerdeValue>,
) -> bool {
    matches!(
        NaveCharge::new(payment_method_data, connector_meta_data),
        Ok(NaveCharge::PaymentRequest(
            NaveRequestKind::Checkout | NaveRequestKind::DynamicQr
        ))
    )
}

// ============================================================================
// Authorize request
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct NaveAmount {
    currency: enums::Currency,
    value: StringMajorUnit,
}

#[derive(Debug, Serialize)]
pub struct NaveSeller {
    pos_id: String,
}

#[derive(Debug, Serialize)]
pub struct NaveProduct {
    name: String,
    description: String,
    quantity: u8,
    unit_price: NaveAmount,
}

#[derive(Debug, Serialize)]
pub struct NaveRequestTransaction {
    amount: NaveAmount,
    products: Vec<NaveProduct>,
    /// `close`: the customer cannot type another amount on a printed QR.
    #[serde(skip_serializing_if = "Option::is_none")]
    qr_amount: Option<&'static str>,
}

/// Only what the caller sent about the customer; nothing is made up.
#[derive(Debug, Default, Serialize)]
pub struct NaveBuyer {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doc_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doc_number: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_email: Option<Email>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phone: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
pub struct NaveAdditionalInfo {
    callback_url: Secret<String>,
}

#[derive(Debug, Serialize)]
pub struct NavePaymentRequestCreateRequest {
    external_payment_id: String,
    seller: NaveSeller,
    transactions: Vec<NaveRequestTransaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer: Option<NaveBuyer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_info: Option<NaveAdditionalInfo>,
    duration_time: i64,
}

/// Every field but the email is required by Nave once the object is sent.
#[derive(Debug, Serialize)]
pub struct NaveCardHolder {
    name: Secret<String>,
    doc_type: &'static str,
    doc_number: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<Email>,
}

#[derive(Debug, Serialize)]
pub struct NaveCardData {
    pan: cards::CardNumber,
    cvv: Secret<String>,
    expiration_month: Secret<i8>,
    expiration_year: Secret<i32>,
    origin: &'static str,
    entry_mode: &'static str,
}

#[derive(Debug, Serialize)]
pub struct NaveDataPrivacy {
    card_data: NaveCardData,
}

#[derive(Debug, Serialize)]
pub struct NavePaymentMethod {
    #[serde(skip_serializing_if = "Option::is_none")]
    holder: Option<NaveCardHolder>,
    installments: u16,
    data_privacy: NaveDataPrivacy,
}

#[derive(Debug, Serialize)]
pub struct NavePaymentCreateRequest {
    external_payment_id: String,
    external_payment_datetime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    soft_descriptor: Option<String>,
    seller: NaveSeller,
    payment_method: NavePaymentMethod,
    /// An object here, a list on a payment request.
    transactions: NaveRequestTransaction,
    #[serde(skip_serializing_if = "Option::is_none")]
    buyer: Option<NaveBuyer>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum NaveAuthorizeRequest {
    Payment(Box<NavePaymentCreateRequest>),
    PaymentRequest(Box<NavePaymentRequestCreateRequest>),
}

fn not_supported(message: &str) -> error_stack::Report<errors::ConnectorError> {
    errors::ConnectorError::NotSupported {
        message: message.to_string(),
        connector: NAVE_CONNECTOR_NAME.into(),
    }
    .into()
}

fn validate_payment(
    item: &PaymentsAuthorizeRouterData,
) -> CustomResult<(), errors::ConnectorError> {
    if item.request.currency != enums::Currency::ARS {
        return Err(errors::ConnectorError::CurrencyNotSupported {
            message: item.request.currency.to_string(),
            connector: NAVE_CONNECTOR_NAME,
        }
        .into());
    }
    match item.request.capture_method {
        None
        | Some(enums::CaptureMethod::Automatic | enums::CaptureMethod::SequentialAutomatic) => {
            Ok(())
        }
        Some(_) => Err(not_supported("manual capture")),
    }
}

/// The external reference Nave keeps, which is how a notification finds the attempt. It is
/// never shortened: a shortened one would find none.
fn external_payment_id(reference: &str) -> CustomResult<String, errors::ConnectorError> {
    let received_length = reference.chars().count();
    if received_length > EXTERNAL_ID_MAX_LENGTH {
        return Err(errors::ConnectorError::MaxFieldLengthViolated {
            connector: NAVE_CONNECTOR_NAME.to_string(),
            field_name: "external_payment_id".to_string(),
            max_length: EXTERNAL_ID_MAX_LENGTH,
            received_length,
        }
        .into());
    }
    Ok(reference.to_string())
}

fn single_product(description: Option<&str>, amount: &NaveAmount) -> Vec<NaveProduct> {
    let text: String = description
        .map(str::trim)
        .filter(|description| !description.is_empty())
        .unwrap_or(DEFAULT_PRODUCT_TEXT)
        .chars()
        .take(PRODUCT_TEXT_MAX_LENGTH)
        .collect();
    vec![NaveProduct {
        name: text.clone(),
        description: text,
        quantity: 1,
        unit_price: amount.clone(),
    }]
}

/// The document the caller sent in `frm_metadata` (`doc_type`, `doc_number`, flat or under
/// `nave`), when it is one of the types Nave documents.
fn customer_document(item: &PaymentsAuthorizeRouterData) -> Option<(&'static str, Secret<String>)> {
    let frm_metadata = item.frm_metadata.as_ref().map(|metadata| metadata.peek());
    let metadata = merge_connector_scoped_metadata(NAVE_METADATA_SCOPE, &[frm_metadata])?;
    let doc_type: String = metadata_text(Some(&metadata), "doc_type")?
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let doc_type = match doc_type.as_str() {
        "DNI" => "DNI",
        "CUIT" => "CUIT",
        _ => return None,
    };
    let number = metadata.get("doc_number").and_then(value_text)?;
    Some((doc_type, Secret::new(number)))
}

fn customer_email(item: &PaymentsAuthorizeRouterData) -> Option<Email> {
    item.request
        .email
        .clone()
        .or_else(|| item.get_optional_billing_email())
}

fn buyer(item: &PaymentsAuthorizeRouterData) -> Option<NaveBuyer> {
    let (doc_type, doc_number) = customer_document(item).unzip();
    let buyer = NaveBuyer {
        name: item
            .request
            .customer_name
            .clone()
            .or_else(|| item.get_optional_billing_full_name()),
        doc_type,
        doc_number,
        user_email: customer_email(item),
        phone: item
            .get_optional_billing()
            .and_then(|billing| billing.phone.as_ref())
            .and_then(|phone| phone.get_number_with_country_code().ok()),
    };
    let is_empty = buyer.name.is_none()
        && buyer.doc_type.is_none()
        && buyer.user_email.is_none()
        && buyer.phone.is_none();
    (!is_empty).then_some(buyer)
}

/// `metadata.installments`, a number or a numeric string. One installment when it is absent;
/// Nave decides which plans the store offers.
fn installments(metadata: Option<&Value>) -> CustomResult<u16, errors::ConnectorError> {
    match metadata.and_then(|metadata| metadata.get("installments")) {
        None | Some(Value::Null) => Ok(1),
        Some(value) => value_text(value)
            .and_then(|text| text.parse::<u16>().ok())
            .filter(|installments| *installments > 0)
            .ok_or_else(|| {
                errors::ConnectorError::InvalidDataFormat {
                    field_name: "metadata.installments".into(),
                }
                .into()
            }),
    }
}

fn card_payment_method(
    item: &PaymentsAuthorizeRouterData,
    card: &Card,
) -> CustomResult<NavePaymentMethod, errors::ConnectorError> {
    if card.card_cvc.peek().trim().is_empty() {
        return Err(errors::ConnectorError::MissingRequiredField {
            field_name: "payment_method_data.card.card_cvc".into(),
        }
        .into());
    }
    let holder_name = card
        .card_holder_name
        .clone()
        .or_else(|| item.get_optional_billing_full_name());
    let holder = holder_name
        .zip(customer_document(item))
        .map(|(name, (doc_type, doc_number))| NaveCardHolder {
            name,
            doc_type,
            doc_number,
            email: customer_email(item),
        });
    Ok(NavePaymentMethod {
        holder,
        installments: installments(item.request.metadata.as_ref())?,
        data_privacy: NaveDataPrivacy {
            card_data: NaveCardData {
                pan: card.card_number.clone(),
                cvv: card.card_cvc.clone(),
                expiration_month: card.get_expiry_month_as_i8()?,
                expiration_year: card.get_expiry_year_as_4_digit_i32()?,
                // The only values Nave takes.
                origin: "non_present",
                entry_mode: "manual",
            },
        },
    })
}

impl TryFrom<&NaveRouterData<&PaymentsAuthorizeRouterData>> for NaveAuthorizeRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &NaveRouterData<&PaymentsAuthorizeRouterData>) -> Result<Self, Self::Error> {
        let router_data = item.router_data;
        validate_payment(router_data)?;
        let account = NaveAccountConfig::try_from(&router_data.connector_meta_data)?;
        let external_payment_id = external_payment_id(&router_data.connector_request_reference_id)?;
        let amount = NaveAmount {
            currency: router_data.request.currency,
            value: item.amount.clone(),
        };
        let products = single_product(router_data.description.as_deref(), &amount);

        match (
            NaveCharge::try_from(router_data)?,
            &router_data.request.payment_method_data,
        ) {
            (NaveCharge::PaymentRequest(kind), _) => {
                let is_online =
                    matches!(kind, NaveRequestKind::Checkout | NaveRequestKind::DynamicQr);
                Ok(Self::PaymentRequest(Box::new(
                    NavePaymentRequestCreateRequest {
                        external_payment_id,
                        seller: NaveSeller {
                            pos_id: kind.pos_id(&account),
                        },
                        transactions: vec![NaveRequestTransaction {
                            amount,
                            products,
                            qr_amount: (kind == NaveRequestKind::StaticQr).then_some("close"),
                        }],
                        buyer: is_online.then(|| buyer(router_data)).flatten(),
                        additional_info: router_data
                            .request
                            .router_return_url
                            .clone()
                            .filter(|_| kind == NaveRequestKind::Checkout)
                            .map(|callback_url| NaveAdditionalInfo { callback_url }),
                        duration_time: kind.duration_seconds(),
                    },
                )))
            }
            (NaveCharge::Card, PaymentMethodData::Card(card)) => {
                // Nave's card API has no 3DS step: charging without the authentication the
                // caller asked for would leave the merchant with the fraud liability.
                if router_data.is_three_ds() {
                    return Err(not_supported("3DS on direct card payments"));
                }
                Ok(Self::Payment(Box::new(NavePaymentCreateRequest {
                    external_payment_id,
                    external_payment_datetime: date_time::date_as_yyyymmddthhmmssmmmz()
                        .change_context(errors::ConnectorError::RequestEncodingFailed)?,
                    soft_descriptor: router_data
                        .request
                        .billing_descriptor
                        .as_ref()
                        .and_then(|descriptor| descriptor.statement_descriptor.clone()),
                    seller: NaveSeller {
                        pos_id: account.pos_id,
                    },
                    payment_method: card_payment_method(router_data, card)?,
                    transactions: NaveRequestTransaction {
                        amount,
                        products,
                        qr_amount: None,
                    },
                    buyer: buyer(router_data),
                })))
            }
            (NaveCharge::Card, _) => Err(errors::ConnectorError::NotImplemented(
                get_unimplemented_payment_method_error_message(NAVE_CONNECTOR_NAME),
            )
            .into()),
        }
    }
}

// ============================================================================
// Created payment request
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveCreatedPaymentRequest {
    pub id: String,
    #[serde(default, deserialize_with = "lenient_text")]
    pub external_payment_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub checkout_url: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub qr_data: Option<String>,
}

fn transaction_response(
    resource_id: ResponseId,
    redirection_data: Option<RedirectForm>,
    connector_metadata: Option<Value>,
    reference: Option<String>,
) -> PaymentsResponseData {
    PaymentsResponseData::TransactionResponse {
        resource_id,
        redirection_data: Box::new(redirection_data),
        mandate_reference: Box::new(None),
        connector_metadata,
        network_txn_id: None,
        connector_response_reference_id: reference,
        incremental_authorization_allowed: None,
        charges: None,
        network_txn_link_id: None,
        payment_account_reference: None,
        authentication_data: None,
    }
}

/// What the `qr_code` next action is built from.
fn qr_code_information(
    qr_data: String,
    duration_seconds: i64,
) -> CustomResult<Value, errors::ConnectorError> {
    let image = QrImage::new_from_data(qr_data.clone())
        .change_context(errors::ConnectorError::ResponseHandlingFailed)?;
    let expires_at = date_time::now_unix_timestamp() + duration_seconds;
    serde_json::to_value(api_models::payments::QrCodeInformation::QrCodeUrl {
        image_data_url: url::Url::parse(&image.data)
            .change_context(errors::ConnectorError::ResponseHandlingFailed)?,
        qr_code_url: None,
        display_to_timestamp: Some(expires_at * 1000),
        expiry_type: None,
        raw_qr_data: Some(qr_data),
    })
    .change_context(errors::ConnectorError::ResponseHandlingFailed)
}

/// The payment request exists and waits for the customer. The checkout redirects, a dynamic QR
/// is shown, and a printed QR or a terminal need nothing on screen.
pub fn created_payment_request_response(
    response: NaveCreatedPaymentRequest,
    kind: NaveRequestKind,
    data: PaymentsAuthorizeRouterData,
) -> CustomResult<PaymentsAuthorizeRouterData, errors::ConnectorError> {
    let redirection_data = match kind {
        NaveRequestKind::Checkout => {
            let checkout_url = response
                .checkout_url
                .ok_or(errors::ConnectorError::ResponseHandlingFailed)
                .attach_printable("nave created the payment request without a checkout_url")?;
            let checkout_url = url::Url::parse(&checkout_url)
                .change_context(errors::ConnectorError::ResponseHandlingFailed)
                .attach_printable("nave's checkout_url is not a URL")?;
            Some(RedirectForm::from((checkout_url, Method::Get)))
        }
        NaveRequestKind::DynamicQr | NaveRequestKind::StaticQr | NaveRequestKind::Point => None,
    };
    let mut metadata = match kind {
        NaveRequestKind::DynamicQr => {
            let qr_data = response
                .qr_data
                .ok_or(errors::ConnectorError::ResponseHandlingFailed)
                .attach_printable("nave created the payment request without qr_data")?;
            qr_code_information(qr_data, kind.duration_seconds())?
        }
        NaveRequestKind::Checkout | NaveRequestKind::StaticQr | NaveRequestKind::Point => {
            serde_json::json!({})
        }
    };
    if let Some(metadata) = metadata.as_object_mut() {
        metadata.insert(REQUEST_TYPE_KEY.to_string(), kind.request_type().into());
    }
    Ok(RouterData {
        status: enums::AttemptStatus::AuthenticationPending,
        response: Ok(transaction_response(
            ResponseId::ConnectorTransactionId(response.id),
            redirection_data,
            Some(metadata),
            Some(data.connector_request_reference_id.clone()),
        )),
        ..data
    })
}

pub fn is_point_attempt(connector_metadata: Option<&Value>) -> bool {
    metadata_text(connector_metadata, REQUEST_TYPE_KEY) == Some(POINT_REQUEST_TYPE)
}

// ============================================================================
// Payments
// ============================================================================

/// An object on a payment, a plain name inside a payment request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NaveStatus {
    Detailed {
        name: String,
        #[serde(default, deserialize_with = "lenient_text")]
        reason_code: Option<String>,
        #[serde(default, deserialize_with = "lenient_text")]
        reason_name: Option<String>,
    },
    Name(String),
    Unreadable(Value),
}

impl NaveStatus {
    fn name(&self) -> String {
        match self {
            Self::Detailed { name, .. } | Self::Name(name) => name.trim().to_ascii_uppercase(),
            Self::Unreadable(_) => String::new(),
        }
    }

    fn reason_code(&self) -> Option<&String> {
        match self {
            Self::Detailed { reason_code, .. } => reason_code.as_ref(),
            Self::Name(_) | Self::Unreadable(_) => None,
        }
    }

    fn reason_name(&self) -> Option<&String> {
        match self {
            Self::Detailed { reason_name, .. } => reason_name.as_ref(),
            Self::Name(_) | Self::Unreadable(_) => None,
        }
    }
}

fn status_name(status: Option<&NaveStatus>) -> String {
    status.map(NaveStatus::name).unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveMoney {
    #[serde(default, deserialize_with = "lenient_text")]
    pub value: Option<String>,
}

impl NaveMoney {
    fn minor_amount(&self, currency: enums::Currency) -> Option<MinorUnit> {
        let amount: StringMajorUnit =
            serde_json::from_value(Value::String(self.value.clone()?)).ok()?;
        convert_back_amount_to_minor_units(&StringMajorUnitForConnector, amount, currency).ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveTicket {
    #[serde(default, deserialize_with = "lenient_text")]
    pub number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveAuthData {
    #[serde(default, deserialize_with = "lenient_text")]
    pub auth_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub acquirer_ref_number: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub status: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub code: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub reason: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub gateway_reason: Option<String>,
    #[serde(default, deserialize_with = "lenient_value")]
    pub ticket: Option<NaveTicket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveTransaction {
    #[serde(default, deserialize_with = "lenient_text")]
    pub id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub creation_date: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub transaction_type: Option<String>,
    /// Without the interest of an installment plan.
    #[serde(default, deserialize_with = "lenient_value")]
    pub amount: Option<NaveMoney>,
    #[serde(default, deserialize_with = "lenient_value")]
    pub auth_data: Option<NaveAuthData>,
}

impl NaveTransaction {
    /// Money returned to the customer: a cancellation before the batch close, a refund after.
    fn is_refund(&self) -> bool {
        self.transaction_type.as_deref().is_some_and(|kind| {
            matches!(
                kind.to_ascii_uppercase().as_str(),
                "CANCEL" | "PARTIAL_CANCEL" | "REFUND" | "PARTIAL_REFUND"
            )
        })
    }

    fn is_new(&self) -> bool {
        self.creation_date
            .as_deref()
            .and_then(|date| {
                OffsetDateTime::parse(date, &time::format_description::well_known::Rfc3339).ok()
            })
            .is_some_and(|created| date_time::now().assume_utc() - created <= NEW_REFUND_MAX_AGE)
    }

    /// Nave lists the attempts it rejected too: only an approved one moved money.
    fn refund_status(&self) -> enums::RefundStatus {
        match self
            .auth_data
            .as_ref()
            .and_then(|auth_data| auth_data.status.as_deref())
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            Some("APPROVED") => enums::RefundStatus::Success,
            Some("REJECTED") => enums::RefundStatus::Failure,
            _ => enums::RefundStatus::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavePayment {
    pub id: String,
    /// The operation code the merchant sees on Nave and on the bank's accreditation.
    #[serde(default, deserialize_with = "lenient_text")]
    pub payment_code: Option<String>,
    #[serde(default)]
    pub status: Option<NaveStatus>,
    #[serde(default, deserialize_with = "lenient_value")]
    pub transactions: Option<Vec<NaveTransaction>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavePaymentState {
    Pending,
    /// Approved, whatever part of it was returned later.
    Paid,
    Rejected,
    /// Undone before it was settled.
    Reversed,
    ChargebackReview,
    ChargedBack,
    Unknown,
}

impl NavePayment {
    fn state(&self) -> NavePaymentState {
        match status_name(self.status.as_ref()).as_str() {
            "PENDING" => NavePaymentState::Pending,
            "APPROVED"
            | "CANCELLED"
            | "REFUNDED"
            | "PARTIALLY_CANCELLED"
            | "PARTIALLY_REFUNDED" => NavePaymentState::Paid,
            "REJECTED" => NavePaymentState::Rejected,
            // The docs also spell it with a typo.
            "PURCHASE_REVERSED" | "PURCHARSE_REVERSED" => NavePaymentState::Reversed,
            "CHARGEBACK_REVIEW" => NavePaymentState::ChargebackReview,
            "CHARGED_BACK" => NavePaymentState::ChargedBack,
            _ => NavePaymentState::Unknown,
        }
    }

    fn transactions(&self) -> &[NaveTransaction] {
        self.transactions.as_deref().unwrap_or_default()
    }

    fn purchase_auth_data(&self) -> Option<&NaveAuthData> {
        self.transactions()
            .iter()
            .find(|transaction| !transaction.is_refund())
            .and_then(|transaction| transaction.auth_data.as_ref())
    }

    /// The refund of this amount that a request has just created, when Nave already lists it.
    fn new_refund(&self, amount: MinorUnit, currency: enums::Currency) -> Option<&NaveTransaction> {
        self.transactions()
            .iter()
            .filter(|transaction| {
                transaction.is_refund()
                    && transaction.is_new()
                    && transaction
                        .amount
                        .as_ref()
                        .and_then(|listed| listed.minor_amount(currency))
                        == Some(amount)
            })
            .max_by(|a, b| a.creation_date.cmp(&b.creation_date))
    }
}

fn is_charged(status: enums::AttemptStatus) -> bool {
    matches!(
        status,
        enums::AttemptStatus::Charged | enums::AttemptStatus::PartialCharged
    )
}

/// The attempt status a payment means. A read never takes back a charge: a payment Nave
/// reversed after it was charged is reported as a refund (see [`reported_activity`]).
fn payment_attempt_status(
    payment: &NavePayment,
    current_status: enums::AttemptStatus,
) -> enums::AttemptStatus {
    let state = payment.state();
    let status = match state {
        NavePaymentState::Paid
        | NavePaymentState::ChargebackReview
        | NavePaymentState::ChargedBack => enums::AttemptStatus::Charged,
        NavePaymentState::Rejected | NavePaymentState::Reversed => enums::AttemptStatus::Failure,
        NavePaymentState::Pending | NavePaymentState::Unknown => enums::AttemptStatus::Pending,
    };
    if state == NavePaymentState::Unknown {
        router_env::logger::warn!(nave_status = ?payment.status, "nave: unknown payment status");
    }
    if status != enums::AttemptStatus::Charged && is_charged(current_status) {
        router_env::logger::warn!(
            nave_status = ?payment.status,
            "nave: a read denies a payment held as charged; it stays charged"
        );
        return current_status;
    }
    status
}

fn payment_error(payment: &NavePayment, transaction_id: String, http_code: u16) -> ErrorResponse {
    let status = payment.status.as_ref();
    let auth_data = payment.purchase_auth_data();
    let code = status
        .and_then(NaveStatus::reason_code)
        .or(auth_data.and_then(|auth_data| auth_data.code.as_ref()))
        .cloned();
    let message = status
        .and_then(NaveStatus::reason_name)
        .or(auth_data.and_then(|auth_data| auth_data.reason.as_ref()))
        .cloned();
    let gateway_reason = auth_data.and_then(|auth_data| auth_data.gateway_reason.clone());
    ErrorResponse {
        code: code.clone().unwrap_or_else(|| NO_ERROR_CODE.to_string()),
        message: message
            .clone()
            .unwrap_or_else(|| NO_ERROR_MESSAGE.to_string()),
        reason: gateway_reason.clone().or(message),
        status_code: http_code,
        attempt_status: Some(enums::AttemptStatus::Failure),
        connector_transaction_id: Some(transaction_id),
        connector_response_reference_id: payment.payment_code.clone(),
        network_advice_code: None,
        network_decline_code: code,
        network_error_message: gateway_reason,
        connector_metadata: None,
    }
}

fn payment_metadata(payment: &NavePayment) -> Option<Value> {
    let receipt = payment
        .purchase_auth_data()
        .map(|auth_data| ReceiptMetadata {
            authorization_code: auth_data.auth_id.clone(),
            ticket_number: auth_data
                .ticket
                .as_ref()
                .and_then(|ticket| ticket.number.clone()),
            reference_number: auth_data.acquirer_ref_number.clone(),
        });
    merge_receipt_into_metadata(
        Some(serde_json::json!({ PAYMENT_ID_KEY: payment.id })),
        receipt,
    )
}

type AttemptOutcome = (
    enums::AttemptStatus,
    Result<PaymentsResponseData, ErrorResponse>,
);

fn payment_outcome(
    payment: &NavePayment,
    current_status: enums::AttemptStatus,
    transaction_id: String,
    reference: &str,
    http_code: u16,
) -> AttemptOutcome {
    let status = payment_attempt_status(payment, current_status);
    let response = if status == enums::AttemptStatus::Failure {
        Err(payment_error(payment, transaction_id, http_code))
    } else {
        Ok(transaction_response(
            ResponseId::ConnectorTransactionId(transaction_id),
            None,
            payment_metadata(payment),
            Some(
                payment
                    .payment_code
                    .clone()
                    .unwrap_or_else(|| reference.to_string()),
            ),
        ))
    };
    (status, response)
}

pub fn card_payment_response(
    payment: &NavePayment,
    data: PaymentsAuthorizeRouterData,
    http_code: u16,
) -> PaymentsAuthorizeRouterData {
    let (status, response) = payment_outcome(
        payment,
        data.status,
        payment.id.clone(),
        &data.connector_request_reference_id,
        http_code,
    );
    RouterData {
        status,
        response,
        ..data
    }
}

// ============================================================================
// Payment requests
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveAttemptedPayment {
    #[serde(default, deserialize_with = "lenient_text")]
    pub payment_id: Option<String>,
    #[serde(default)]
    pub status: Option<NaveStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavePaymentAttempts {
    #[serde(default)]
    pub attempts: Option<i64>,
    #[serde(default)]
    pub payments: Option<Vec<NaveAttemptedPayment>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavePaymentRequest {
    pub id: String,
    #[serde(default)]
    pub status: Option<NaveStatus>,
    #[serde(default)]
    pub payment_retries_allowed: Option<i64>,
    #[serde(default)]
    pub payment_attempts: Option<NavePaymentAttempts>,
}

impl NavePaymentRequest {
    fn approved_payment_id(&self) -> Option<&String> {
        self.payment_attempts
            .as_ref()?
            .payments
            .as_ref()?
            .iter()
            .find(|payment| status_name(payment.status.as_ref()) == "APPROVED")?
            .payment_id
            .as_ref()
    }

    /// The customer can pay again after a rejection until the attempts run out. Without the
    /// counters the request is taken as still payable; its expiration ends it.
    fn has_retries_left(&self) -> bool {
        let attempts = self
            .payment_attempts
            .as_ref()
            .and_then(|payment_attempts| payment_attempts.attempts);
        match (attempts, self.payment_retries_allowed) {
            (Some(attempts), Some(allowed)) => attempts < allowed,
            _ => true,
        }
    }

    fn attempt_status(&self) -> enums::AttemptStatus {
        let name = status_name(self.status.as_ref());
        match name.as_str() {
            _ if self.approved_payment_id().is_some() => enums::AttemptStatus::Charged,
            "SUCCESS_PROCESSED" => enums::AttemptStatus::Charged,
            "FAILURE_PROCESSED" if !self.has_retries_left() => enums::AttemptStatus::Failure,
            "EXPIRED" | "BLOCKED" => enums::AttemptStatus::Failure,
            "DISABLED" => enums::AttemptStatus::Voided,
            "PENDING" | "PROCESSED" | "PROCESSING" | "FAILURE_PROCESSED" => {
                enums::AttemptStatus::AuthenticationPending
            }
            _ => {
                router_env::logger::warn!(
                    nave_status = ?self.status,
                    "nave: unknown payment request status"
                );
                enums::AttemptStatus::AuthenticationPending
            }
        }
    }
}

fn payment_request_outcome(
    payment_request: &NavePaymentRequest,
    current_status: enums::AttemptStatus,
    transaction_id: String,
    reference: &str,
    http_code: u16,
) -> AttemptOutcome {
    let mut status = payment_request.attempt_status();
    if status != enums::AttemptStatus::Charged && is_charged(current_status) {
        router_env::logger::warn!(
            nave_status = ?payment_request.status,
            "nave: a payment request read denies a payment held as charged; it stays charged"
        );
        status = current_status;
    }
    if status == enums::AttemptStatus::Failure {
        let code = status_name(payment_request.status.as_ref());
        let message = match code.as_str() {
            "EXPIRED" => "The payment request expired before it was paid",
            "BLOCKED" => "Nave blocked the payment request (fraud rules or too many attempts)",
            _ => "Every payment attempt was rejected",
        };
        return (
            status,
            Err(ErrorResponse {
                code,
                message: message.to_string(),
                reason: Some(message.to_string()),
                status_code: http_code,
                attempt_status: Some(status),
                connector_transaction_id: Some(transaction_id),
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            }),
        );
    }
    let connector_metadata = payment_request
        .approved_payment_id()
        .map(|payment_id| serde_json::json!({ PAYMENT_ID_KEY: payment_id }));
    (
        status,
        Ok(transaction_response(
            ResponseId::ConnectorTransactionId(transaction_id),
            None,
            connector_metadata,
            Some(reference.to_string()),
        )),
    )
}

// ============================================================================
// Sync
// ============================================================================

/// What a sync reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NaveSyncTarget {
    Payment(String),
    PaymentRequest(String),
    /// The creation was never answered, so there is no Nave id: a charge may still exist.
    ExternalReference(String),
}

impl From<&PaymentsSyncRouterData> for NaveSyncTarget {
    fn from(item: &PaymentsSyncRouterData) -> Self {
        let metadata = item.request.connector_meta.as_ref();
        if let Some(payment_id) = metadata_text(metadata, PAYMENT_ID_KEY) {
            return Self::Payment(payment_id.to_string());
        }
        match stored_transaction_id(item) {
            Some(id)
                if is_payment_request_attempt(
                    item.payment_method,
                    item.request.connector_meta.as_ref(),
                ) =>
            {
                Self::PaymentRequest(id)
            }
            Some(id) => Self::Payment(id),
            None => Self::ExternalReference(item.connector_request_reference_id.clone()),
        }
    }
}

fn stored_transaction_id(item: &PaymentsSyncRouterData) -> Option<String> {
    item.request
        .connector_transaction_id
        .get_connector_transaction_id()
        .ok()
        .filter(|id| !id.trim().is_empty())
}

fn is_payment_request_attempt(
    payment_method: enums::PaymentMethod,
    connector_metadata: Option<&Value>,
) -> bool {
    payment_method == enums::PaymentMethod::Wallet
        || metadata_text(connector_metadata, REQUEST_TYPE_KEY).is_some()
}

/// `GET /payments/external_payment_id/{reference}`: partial payments, without transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavePaymentList {
    #[serde(default)]
    pub payments: Vec<NavePayment>,
}

impl NavePaymentList {
    /// The reference is not unique at Nave: a paid one wins, then one still in process.
    fn deciding_payment(&self) -> Option<&NavePayment> {
        self.payments.iter().max_by_key(|payment| {
            match payment_attempt_status(payment, enums::AttemptStatus::Pending) {
                enums::AttemptStatus::Charged => 2,
                enums::AttemptStatus::Pending => 1,
                _ => 0,
            }
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum NaveSyncResponse {
    Payment(Box<NavePayment>),
    PaymentRequest(NavePaymentRequest),
    Payments(NavePaymentList),
}

/// The payment a lookup by reference found. Nothing found proves nothing (Nave can take a
/// while to list a charge), and only a paid one settles a payment request: the customer can pay
/// it again after a rejection, with a payment of another id. Both leave the attempt as it is.
///
/// The lookup needs a POS ID and asks for the online store's: a QR or terminal charge whose
/// creation was never answered, on a POS ID of its own, is not found here.
fn listed_payment_outcome(
    list: &NavePaymentList,
    item: &PaymentsSyncRouterData,
    http_code: u16,
) -> AttemptOutcome {
    let outcome = list.deciding_payment().map(|payment| {
        payment_outcome(
            payment,
            item.status,
            payment.id.clone(),
            &item.connector_request_reference_id,
            http_code,
        )
    });
    match outcome {
        Some((status, _))
            if status != enums::AttemptStatus::Charged
                && is_payment_request_attempt(
                    item.payment_method,
                    item.request.connector_meta.as_ref(),
                ) =>
        {
            None
        }
        outcome => outcome,
    }
    .unwrap_or_else(|| {
        (
            item.status,
            Ok(transaction_response(
                ResponseId::NoResponseId,
                None,
                None,
                None,
            )),
        )
    })
}

impl TryFrom<ResponseRouterData<PSync, NaveSyncResponse, PaymentsSyncData, PaymentsResponseData>>
    for RouterData<PSync, PaymentsSyncData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<PSync, NaveSyncResponse, PaymentsSyncData, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let data = item.data;
        let reference = data.connector_request_reference_id.as_str();
        let stored_id = stored_transaction_id(&data);
        let ((status, response), activity) = match &item.response {
            NaveSyncResponse::Payment(payment) => {
                let outcome = payment_outcome(
                    payment,
                    data.status,
                    stored_id.unwrap_or_else(|| payment.id.clone()),
                    reference,
                    item.http_code,
                );
                let activity = is_charged(outcome.0)
                    .then(|| reported_activity(payment, data.request.amount, data.request.currency))
                    .flatten();
                (outcome, activity)
            }
            NaveSyncResponse::PaymentRequest(payment_request) => (
                payment_request_outcome(
                    payment_request,
                    data.status,
                    stored_id.unwrap_or_else(|| payment_request.id.clone()),
                    reference,
                    item.http_code,
                ),
                None,
            ),
            NaveSyncResponse::Payments(list) => {
                (listed_payment_outcome(list, &data, item.http_code), None)
            }
        };
        let stored_metadata = data.request.connector_meta.clone();
        let mut router_data = Self {
            status,
            response,
            ..data
        };
        keep_stored_metadata(&mut router_data, stored_metadata.as_ref());
        if let Some(activity) = activity {
            match router_data.connector_response.as_mut() {
                Some(connector_response) => connector_response.set_reported_activity(activity),
                None => {
                    router_data.connector_response =
                        Some(ConnectorResponseData::with_reported_activity(activity));
                }
            }
        }
        Ok(router_data)
    }
}

/// The refunds and the chargeback a charged payment shows, made on Nave's panel or through
/// Hyperswitch: the reconciliation recognizes the ones Hyperswitch already holds by their id.
pub fn reported_activity(
    payment: &NavePayment,
    payment_amount: MinorUnit,
    currency: enums::Currency,
) -> Option<ConnectorReportedActivity> {
    let state = payment.state();
    let mut refunds: Vec<ConnectorReportedRefund> = payment
        .transactions()
        .iter()
        .filter(|transaction| {
            transaction.is_refund() && transaction.refund_status() == enums::RefundStatus::Success
        })
        .filter_map(|transaction| {
            let amount = transaction
                .amount
                .as_ref()
                .and_then(|amount| amount.minor_amount(currency));
            let refund = transaction.id.clone().zip(amount);
            if refund.is_none() {
                router_env::logger::warn!(
                    payment_id = %payment.id,
                    "nave: a refund without an id or a readable amount is not reported"
                );
            }
            refund.map(|(connector_refund_id, amount)| ConnectorReportedRefund {
                connector_refund_id,
                amount,
                status: enums::RefundStatus::Success,
                amount_is_remaining_balance: false,
                amount_is_cumulative_total: false,
            })
        })
        .collect();
    if state == NavePaymentState::Reversed {
        refunds.push(ConnectorReportedRefund {
            connector_refund_id: format!("{REVERSAL_REFUND_ID_PREFIX}{}", payment.id),
            // Ignored for a balance refund: the reconciliation computes it.
            amount: payment_amount,
            status: enums::RefundStatus::Success,
            amount_is_remaining_balance: true,
            amount_is_cumulative_total: false,
        });
    }
    let dispute_status = match state {
        NavePaymentState::ChargebackReview => Some(enums::DisputeStatus::DisputeOpened),
        NavePaymentState::ChargedBack => Some(enums::DisputeStatus::DisputeLost),
        NavePaymentState::Pending
        | NavePaymentState::Paid
        | NavePaymentState::Rejected
        | NavePaymentState::Reversed
        | NavePaymentState::Unknown => None,
    };
    let dispute = dispute_status.map(|status| ConnectorReportedDispute {
        // Nave gives a chargeback no id of its own.
        connector_dispute_id: payment.id.clone(),
        stage: enums::DisputeStage::Dispute,
        status,
        connector_status: status_name(payment.status.as_ref()),
        amount: payment_amount,
        currency,
        reason: payment
            .status
            .as_ref()
            .and_then(NaveStatus::reason_name)
            .cloned(),
    });
    (!refunds.is_empty() || dispute.is_some())
        .then_some(ConnectorReportedActivity { refunds, dispute })
}

// ============================================================================
// Cancel a payment request
// ============================================================================

#[derive(Debug, Serialize)]
pub struct NaveCancelReason {
    code: &'static str,
    description: &'static str,
}

#[derive(Debug, Serialize)]
pub struct NaveCancelRequest {
    reason: NaveCancelReason,
}

impl Default for NaveCancelRequest {
    fn default() -> Self {
        Self {
            reason: NaveCancelReason {
                code: "disabled_from_saas",
                description: "Cancelled by the merchant",
            },
        }
    }
}

/// A card attempt holds the id of a payment. Nave would not find a payment request with it, which
/// reads as "nobody can pay it", and a card that may still be charged would be voided.
pub fn cancellable_payment_request_id(
    item: &PaymentsCancelRouterData,
) -> CustomResult<&str, errors::ConnectorError> {
    if is_payment_request_attempt(item.payment_method, item.request.connector_meta.as_ref()) {
        Ok(&item.request.connector_transaction_id)
    } else {
        Err(not_supported("Cancelling a card charge"))
    }
}

pub fn cancelled_payment_request_response(
    data: PaymentsCancelRouterData,
) -> PaymentsCancelRouterData {
    RouterData {
        status: enums::AttemptStatus::Voided,
        response: Ok(transaction_response(
            ResponseId::ConnectorTransactionId(data.request.connector_transaction_id.clone()),
            None,
            None,
            None,
        )),
        ..data
    }
}

pub fn attempt_status_after_refused_cancel(code: &str) -> Option<enums::AttemptStatus> {
    matches!(code, "payment_request_is_disabled" | "not_found")
        .then_some(enums::AttemptStatus::Voided)
}

// ============================================================================
// Refunds
// ============================================================================

/// An empty object returns everything left. Any amount, even the whole one, is a partial
/// refund for Nave, which has to be enabled on the account and has a minimum.
#[derive(Debug, Serialize)]
pub struct NaveRefundRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    amount: Option<NaveAmount>,
}

impl<F> From<&NaveRouterData<&RefundsRouterData<F>>> for NaveRefundRequest {
    fn from(item: &NaveRouterData<&RefundsRouterData<F>>) -> Self {
        let request = &item.router_data.request;
        let is_partial = request.minor_refund_amount != request.minor_payment_amount;
        Self {
            amount: is_partial.then(|| NaveAmount {
                currency: request.currency,
                value: item.amount.clone(),
            }),
        }
    }
}

/// One key per refund, so a repeated request never returns the money twice. An id over Nave's
/// limit is hashed, which keeps it the same on every retry.
pub fn refund_idempotency_key(refund_id: &str) -> String {
    if refund_id.chars().count() <= EXTERNAL_ID_MAX_LENGTH {
        return refund_id.to_string();
    }
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(refund_id.as_bytes()))
        .chars()
        .take(EXTERNAL_ID_MAX_LENGTH)
        .collect()
}

/// The payment to refund. A payment request's own id is never sent: Nave refunds payments.
pub fn refundable_payment_id<F>(
    item: &RefundsRouterData<F>,
) -> CustomResult<String, errors::ConnectorError> {
    let metadata = item.request.connector_metadata.as_ref();
    match metadata_text(metadata, PAYMENT_ID_KEY) {
        Some(payment_id) => Ok(payment_id.to_string()),
        None if metadata_text(metadata, REQUEST_TYPE_KEY).is_some() => {
            Err(errors::ConnectorError::MissingRequiredField {
                field_name: "connector_metadata.nave_payment_id (sync the payment first)".into(),
            }
            .into())
        }
        None => Ok(item.request.connector_transaction_id.clone()),
    }
}

pub fn stored_refund_transaction_id(request: &RefundsData) -> Option<String> {
    request
        .connector_refund_id
        .clone()
        .filter(|id| !id.trim().is_empty())
}

fn refund_error(
    code: &str,
    message: &str,
    status_code: u16,
    connector_transaction_id: String,
) -> ErrorResponse {
    ErrorResponse {
        code: code.to_string(),
        message: message.to_string(),
        reason: Some(message.to_string()),
        status_code,
        attempt_status: None,
        connector_transaction_id: Some(connector_transaction_id),
        connector_response_reference_id: None,
        network_advice_code: None,
        network_decline_code: None,
        network_error_message: None,
        connector_metadata: None,
    }
}

/// Nave answers a refund with the whole payment. When the refund is not among its transactions
/// it is left pending without an id, and the payment sync finds it later.
pub fn executed_refund_response(
    payment: &NavePayment,
    data: RefundsRouterData<Execute>,
    http_code: u16,
) -> RefundsRouterData<Execute> {
    let transaction = payment.new_refund(data.request.minor_refund_amount, data.request.currency);
    let refund = transaction.and_then(|transaction| {
        transaction
            .id
            .clone()
            .map(|id| (id, transaction.refund_status(), transaction))
    });
    let response = match refund {
        Some((_, enums::RefundStatus::Failure, transaction)) => {
            let auth_data = transaction.auth_data.as_ref();
            let text = |field: fn(&NaveAuthData) -> Option<&String>| auth_data.and_then(field);
            Err(refund_error(
                text(|auth_data| auth_data.code.as_ref()).map_or("REFUND_REJECTED", |code| code),
                text(|auth_data| {
                    auth_data
                        .gateway_reason
                        .as_ref()
                        .or(auth_data.reason.as_ref())
                })
                .map_or("Nave rejected the refund", |reason| reason),
                http_code,
                payment.id.clone(),
            ))
        }
        Some((connector_refund_id, refund_status, _)) => Ok(RefundsResponseData {
            connector_refund_id,
            refund_status,
        }),
        None => Err(refund_error(
            "REFUND_NOT_LISTED",
            "Nave accepted the refund but does not list it yet",
            UNCERTAIN_REFUND_STATUS_CODE,
            payment.id.clone(),
        )),
    };
    RouterData { response, ..data }
}

pub fn synced_refund_response(
    payment: &NavePayment,
    data: RefundsRouterData<RSync>,
) -> CustomResult<RefundsRouterData<RSync>, errors::ConnectorError> {
    let connector_refund_id = stored_refund_transaction_id(&data.request)
        .ok_or(errors::ConnectorError::MissingConnectorRefundID)?;
    let refund_status = payment
        .transactions()
        .iter()
        .find(|transaction| transaction.id.as_ref() == Some(&connector_refund_id))
        .map_or(data.request.refund_status, NaveTransaction::refund_status);
    Ok(RouterData {
        response: Ok(RefundsResponseData {
            connector_refund_id,
            refund_status,
        }),
        ..data
    })
}

/// An error that does not say whether the money was returned must not fail the refund: a second
/// one could return it twice.
pub fn keep_uncertain_refund_pending(mut error: ErrorResponse) -> ErrorResponse {
    if UNCERTAIN_REFUND_CODES.contains(&error.code.as_str()) {
        error.status_code = UNCERTAIN_REFUND_STATUS_CODE;
    }
    error
}

// ============================================================================
// Errors
// ============================================================================

/// Nave has three shapes: `{code, message, detail}`, `{message: CODE, detail}` and
/// `{code, detail: [...]}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveErrorResponse {
    #[serde(default)]
    pub code: Option<Value>,
    #[serde(default)]
    pub message: Option<Value>,
    #[serde(default)]
    pub detail: Option<Value>,
}

/// Text as it is, a list or an object as JSON.
fn detail_text(value: &Value) -> Option<String> {
    match value {
        Value::Array(items) if items.is_empty() => None,
        Value::Array(_) | Value::Object(_) => Some(value.to_string()),
        _ => value_text(value),
    }
}

impl NaveErrorResponse {
    pub fn into_error_response(self, status_code: u16) -> ErrorResponse {
        let code = self.code.as_ref().and_then(value_text);
        let message = self.message.as_ref().and_then(detail_text);
        let detail = self.detail.as_ref().and_then(detail_text);
        // A sentence in `message` is not a code.
        let message_code = message
            .clone()
            .filter(|message| !message.contains(char::is_whitespace));
        ErrorResponse {
            message: if code.is_some() {
                message.clone().or_else(|| detail.clone())
            } else {
                detail.clone().or_else(|| message.clone())
            }
            .unwrap_or_else(|| NO_ERROR_MESSAGE.to_string()),
            code: code
                .or(message_code)
                .unwrap_or_else(|| status_code.to_string()),
            reason: detail.or(message),
            status_code,
            attempt_status: None,
            connector_transaction_id: None,
            connector_response_reference_id: None,
            network_advice_code: None,
            network_decline_code: None,
            network_error_message: None,
            connector_metadata: None,
        }
    }
}

// ============================================================================
// Notifications
// ============================================================================

/// The check URLs a notification also carries are left out: they are never called.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NaveWebhookBody {
    #[serde(default, deserialize_with = "lenient_text")]
    pub payment_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub payment_request_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub external_payment_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub status: Option<String>,
    #[serde(default, deserialize_with = "lenient_text")]
    pub disabled_reason: Option<String>,
}

impl NaveWebhookBody {
    pub fn external_reference(self) -> Option<String> {
        self.external_payment_id
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::str::FromStr;

    use hyperswitch_domain_models::{
        connector_endpoints::Connectors,
        payment_address::PaymentAddress,
        router_flow_types::{
            access_token_auth::AccessTokenAuth,
            payments::{Authorize, Void},
        },
        router_request_types::{
            AccessTokenRequestData, PaymentsAuthorizeData, PaymentsCancelData, SyncRequestType,
        },
    };
    use hyperswitch_interfaces::api::ConnectorIntegration;
    use serde_json::json;
    use time::format_description::well_known::Rfc3339;

    use super::*;
    use crate::connectors::Nave;

    const ATTEMPT_ID: &str = "pay_Q3bXmkf8yH2JD6x1Ns9V_1";
    const POS_ID: &str = "7a1f2c3d-0000-4000-8000-000000000001";
    const QR_POS_ID: &str = "7a1f2c3d-0000-4000-8000-000000000002";
    const POINT_POS_ID: &str = "7a1f2c3d-0000-4000-8000-000000000003";
    const REQUEST_ID: &str = "ebac56ab-89f2-4419-941e-670f801d9c7b";
    const PAYMENT_ID: &str = "63289b30-a39e-4cde-8e0a-85e0a9a43c02";
    const PURCHASE_ID: &str = "675db0fe-74b3-466d-a205-60448d0c6ac1";
    const REFUND_ID: &str = "0b7c6f1e-52f7-4c0c-9f1e-1f3f0a8f5a11";
    const RETURN_URL: &str =
        "https://hyperswitch.example/payments/pay_1/merchant_1/redirect/response/nave";

    fn authorize_request_data(payment_method_data: PaymentMethodData) -> PaymentsAuthorizeData {
        PaymentsAuthorizeData {
            payment_method_data,
            amount: 150_050,
            minor_amount: MinorUnit::new(150_050),
            order_tax_amount: None,
            email: None,
            customer_name: None,
            currency: enums::Currency::ARS,
            confirm: true,
            capture_method: Some(enums::CaptureMethod::Automatic),
            router_return_url: Some(Secret::new(RETURN_URL.to_string())),
            webhook_url: None,
            complete_authorize_url: None,
            setup_future_usage: None,
            mandate_id: None,
            off_session: None,
            customer_acceptance: None,
            setup_mandate_details: None,
            browser_info: None,
            order_details: None,
            order_category: None,
            session_token: None,
            enrolled_for_3ds: false,
            related_transaction_id: None,
            payment_experience: None,
            payment_method_type: None,
            surcharge_details: None,
            customer_id: None,
            request_incremental_authorization: false,
            metadata: None,
            authentication_data: None,
            request_extended_authorization: None,
            split_payments: None,
            merchant_order_reference_id: None,
            integrity_object: None,
            shipping_cost: None,
            additional_payment_method_data: None,
            merchant_account_id: None,
            merchant_config_currency: None,
            connector_testing_data: None,
            order_id: None,
            locale: None,
            payment_channel: None,
            enable_partial_authorization: None,
            enable_overcapture: None,
            ucs_authentication_data: None,
            force_3ds_challenge: None,
            guest_customer: None,
            is_stored_credential: None,
            mit_category: None,
            billing_descriptor: None,
            tokenization: None,
            partner_merchant_identifier_details: None,
            feature_metadata: None,
            installment_details: None,
            connector_intent_metadata: None,
            is_account_funded_transaction: None,
            recipient_details: None,
            business_country: None,
            enable_avs_check: None,
            enable_account_name_verification: None,
            router_notification_url: None,
        }
    }

    fn sync_request_data(
        connector_transaction_id: ResponseId,
        connector_meta: Option<Value>,
    ) -> PaymentsSyncData {
        PaymentsSyncData {
            connector_transaction_id,
            encoded_data: None,
            capture_method: None,
            connector_meta,
            sync_type: SyncRequestType::SinglePaymentSync,
            mandate_id: None,
            payment_method_type: None,
            currency: enums::Currency::ARS,
            payment_experience: None,
            split_payments: None,
            amount: MinorUnit::new(10_000),
            integrity_object: None,
            connector_reference_id: None,
            setup_future_usage: None,
            feature_metadata: None,
            connector_mandate_id: None,
            enable_partial_authorization: None,
            is_overcapture_enabled: None,
            attempt_created_at: None,
        }
    }

    fn refund_request_data(minor_refund_amount: i64) -> RefundsData {
        RefundsData {
            refund_id: "ref_nave_1".to_string(),
            connector_transaction_id: PAYMENT_ID.to_string(),
            connector_refund_id: None,
            currency: enums::Currency::ARS,
            payment_amount: 10_000,
            reason: None,
            webhook_url: None,
            refund_amount: minor_refund_amount,
            connector_metadata: None,
            refund_connector_metadata: None,
            browser_info: None,
            split_refunds: None,
            minor_payment_amount: MinorUnit::new(10_000),
            minor_refund_amount: MinorUnit::new(minor_refund_amount),
            integrity_object: None,
            refund_status: enums::RefundStatus::Pending,
            merchant_account_id: None,
            merchant_config_currency: None,
            payment_connector_request_reference_id: None,
            capture_method: None,
            additional_payment_method_data: None,
            payment_method_data: None,
            mandate_id: None,
            payment_feature_metadata: None,
            feature_metadata: None,
        }
    }

    fn router_data<F, Req, Res>(
        request: Req,
        status: enums::AttemptStatus,
        payment_method: enums::PaymentMethod,
    ) -> RouterData<F, Req, Res> {
        RouterData {
            flow: std::marker::PhantomData,
            merchant_id: common_utils::id_type::MerchantId::try_from(std::borrow::Cow::from(
                "nave",
            ))
            .unwrap(),
            customer_id: None,
            connector_customer: None,
            connector: "nave".to_string(),
            payment_id: "pay_Q3bXmkf8yH2JD6x1Ns9V".to_string(),
            attempt_id: ATTEMPT_ID.to_string(),
            tenant_id: common_utils::id_type::TenantId::try_from_string("public".to_string())
                .unwrap(),
            status,
            payment_method,
            connector_auth_type: test_auth(),
            description: None,
            address: PaymentAddress::default(),
            auth_type: enums::AuthenticationType::NoThreeDs,
            connector_meta_data: Some(Secret::new(json!({ "pos_id": POS_ID }))),
            connector_wallets_details: None,
            amount_captured: None,
            access_token: None,
            session_token: None,
            reference_id: None,
            payment_method_token: None,
            recurring_mandate_payment_data: None,
            preprocessing_id: None,
            payment_method_balance: None,
            connector_api_version: None,
            request,
            response: Err(ErrorResponse::default()),
            connector_request_reference_id: ATTEMPT_ID.to_string(),
            #[cfg(feature = "payouts")]
            payout_method_data: None,
            #[cfg(feature = "payouts")]
            quote_id: None,
            test_mode: Some(true),
            connector_http_status_code: None,
            external_latency: None,
            apple_pay_flow: None,
            frm_metadata: None,
            dispute_id: None,
            refund_id: None,
            connector_response: None,
            payment_method_status: None,
            minor_amount_captured: None,
            minor_amount_capturable: None,
            integrity_check: Ok(()),
            additional_merchant_data: None,
            header_payload: None,
            connector_mandate_request_reference_id: None,
            l2_l3_data: None,
            authentication_id: None,
            psd2_sca_exemption_type: None,
            raw_connector_response: None,
            is_payment_id_from_merchant: None,
            payment_method_type: None,
            payout_id: None,
            authorized_amount: None,
            accept_amount_mismatch: None,
            customer_document_details: None,
            customer_date_of_birth: None,
            feature_data: None,
            sender_payment_instrument_id: None,
            connector_returned_payment_method_details: None,
        }
    }

    fn test_auth() -> ConnectorAuthType {
        ConnectorAuthType::BodyKey {
            api_key: Secret::new("sample_client_secret".to_string()),
            key1: Secret::new("sample_client_id".to_string()),
        }
    }

    fn card() -> Card {
        Card {
            card_number: cards::CardNumber::from_str("4761229999000231").unwrap(),
            card_exp_month: Secret::new("12".to_string()),
            card_exp_year: Secret::new("31".to_string()),
            card_cvc: Secret::new("078".to_string()),
            card_issuer: None,
            card_network: None,
            card_type: None,
            card_subtype: None,
            card_segment_type: None,
            funding_source: None,
            card_issuing_country: None,
            card_issuing_country_code: None,
            bank_code: None,
            nick_name: None,
            card_holder_name: Some(Secret::new("Titular de ejemplo".to_string())),
            co_badged_card_data: None,
        }
    }

    fn authorize(payment_method_data: PaymentMethodData) -> PaymentsAuthorizeRouterData {
        let payment_method = match payment_method_data {
            PaymentMethodData::Card(_) => enums::PaymentMethod::Card,
            _ => enums::PaymentMethod::Wallet,
        };
        router_data::<Authorize, _, _>(
            authorize_request_data(payment_method_data),
            enums::AttemptStatus::Started,
            payment_method,
        )
    }

    fn authorize_card() -> PaymentsAuthorizeRouterData {
        authorize(PaymentMethodData::Card(card()))
    }

    fn authorize_wallet(wallet: WalletData) -> PaymentsAuthorizeRouterData {
        authorize(PaymentMethodData::Wallet(wallet))
    }

    fn major_amount(value: &str) -> StringMajorUnit {
        serde_json::from_value(json!(value)).unwrap()
    }

    fn body(data: &PaymentsAuthorizeRouterData) -> CustomResult<Value, errors::ConnectorError> {
        NaveAuthorizeRequest::try_from(&NaveRouterData::from((major_amount("1500.50"), data)))
            .and_then(|request| {
                serde_json::to_value(request)
                    .change_context(errors::ConnectorError::RequestEncodingFailed)
            })
    }

    fn payment(status: &str, transactions: Value) -> NavePayment {
        serde_json::from_value(json!({
            "id": PAYMENT_ID,
            "payment_code": "PON410816299",
            "external_payment_id": ATTEMPT_ID,
            "status": {
                "name": status,
                "reason_code": "reason_code_from_nave",
                "reason_name": "Reason from Nave"
            },
            "available_balance": { "total_amount": { "value": "100.00", "currency": "ARS" } },
            "transactions": transactions
        }))
        .unwrap()
    }

    fn transaction(id: &str, kind: &str, value: &str, status: &str, date: &str) -> Value {
        json!({
            "id": id,
            "creation_date": date,
            "transaction_type": kind,
            "amount": { "value": value, "currency": "ARS" },
            "auth_data": {
                "id": "8a078dfc-9dfe-4c9a-a240-bc678ec2806d",
                "auth_id": "004873",
                "acquirer_ref_number": "613417433197",
                "code": "transaction_code",
                "reason": "Transaction reason",
                "gateway_reason": "Gateway reason",
                "status": status,
                "ticket": { "number": "4", "batch": "262" }
            }
        })
    }

    fn purchase(status: &str) -> Value {
        transaction(
            PURCHASE_ID,
            "PURCHASE",
            "100.00",
            status,
            "2026-05-14T20:22:44.383Z",
        )
    }

    fn sync(
        payment_method: enums::PaymentMethod,
        status: enums::AttemptStatus,
        transaction_id: Option<&str>,
        connector_meta: Option<Value>,
    ) -> PaymentsSyncRouterData {
        let transaction_id = transaction_id.map_or(ResponseId::NoResponseId, |id| {
            ResponseId::ConnectorTransactionId(id.to_string())
        });
        router_data(
            sync_request_data(transaction_id, connector_meta),
            status,
            payment_method,
        )
    }

    fn synced(data: PaymentsSyncRouterData, response: NaveSyncResponse) -> PaymentsSyncRouterData {
        RouterData::try_from(ResponseRouterData {
            response,
            data,
            http_code: 200,
        })
        .unwrap()
    }

    fn payment_request(status: &str, attempts: i64, payments: Value) -> NavePaymentRequest {
        serde_json::from_value(json!({
            "id": REQUEST_ID,
            "payment_type": "ecommerce",
            "status": { "name": status },
            "payment_retries_allowed": 5,
            "payment_attempts": { "attempts": attempts, "payments": payments }
        }))
        .unwrap()
    }

    struct Parts {
        transaction_id: Option<String>,
        redirection: Option<RedirectForm>,
        metadata: Option<Value>,
        reference: Option<String>,
    }

    fn parts<F, Req>(data: &RouterData<F, Req, PaymentsResponseData>) -> Parts {
        match data.response.as_ref().unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_metadata,
                connector_response_reference_id,
                ..
            } => Parts {
                transaction_id: resource_id.get_connector_transaction_id().ok(),
                redirection: (**redirection_data).clone(),
                metadata: connector_metadata.clone(),
                reference: connector_response_reference_id.clone(),
            },
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn activity(data: &PaymentsSyncRouterData) -> Option<&ConnectorReportedActivity> {
        data.connector_response
            .as_ref()
            .and_then(ConnectorResponseData::get_reported_activity)
    }

    // ---- account -------------------------------------------------------------------------

    #[test]
    fn the_client_secret_and_id_are_both_required() {
        let auth = NaveAuthType::try_from(&test_auth()).unwrap();
        assert_eq!(auth.client_id.peek(), "sample_client_id");
        assert_eq!(auth.client_secret.peek(), "sample_client_secret");
        assert!(NaveAuthType::try_from(&ConnectorAuthType::BodyKey {
            api_key: Secret::new("secret".to_string()),
            key1: Secret::new(" ".to_string()),
        })
        .is_err());
        assert!(NaveAuthType::try_from(&ConnectorAuthType::HeaderKey {
            api_key: Secret::new("secret".to_string()),
        })
        .is_err());
    }

    #[test]
    fn the_account_needs_the_pos_id_of_the_online_store() {
        let config = |metadata: Value| NaveAccountConfig::try_from(&Some(Secret::new(metadata)));
        let account = config(json!({ "pos_id": format!(" {POS_ID} "), "qr_pos_id": "" })).unwrap();
        assert_eq!(account.pos_id, POS_ID);
        assert_eq!(account.qr_pos_id, None);
        assert!(NaveAccountConfig::try_from(&None).is_err());
        assert!(config(json!({ "qr_pos_id": QR_POS_ID })).is_err());
        assert!(config(json!({ "pos_id": 12 })).is_err());
        assert!(config(json!({ "pos_id": POS_ID, "point_pos_id": 12 })).is_err());
    }

    #[test]
    fn a_token_lifetime_can_be_a_number_or_text() {
        for (expires_in, expected) in [
            (json!(2611), 2611),
            (json!("86400"), 86400),
            (json!(null), DEFAULT_ACCESS_TOKEN_SECONDS),
        ] {
            let response: NaveAccessTokenResponse = serde_json::from_value(json!({
                "access_token": "token", "scope": "read", "expires_in": expires_in,
                "token_type": "Bearer"
            }))
            .unwrap();
            let data = router_data::<AccessTokenAuth, _, AccessToken>(
                AccessTokenRequestData {
                    app_id: Secret::new("app".to_string()),
                    id: None,
                    authentication_token: None,
                    current_flow: None,
                },
                enums::AttemptStatus::Started,
                enums::PaymentMethod::Card,
            );
            let token = RouterData::try_from(ResponseRouterData {
                response,
                data,
                http_code: 200,
            })
            .unwrap()
            .response
            .unwrap();
            assert_eq!(token.expires, expected);
            assert_eq!(token.token.peek(), "token");
        }
    }

    // ---- authorize -----------------------------------------------------------------------

    #[test]
    fn a_checkout_creates_a_payment_request_with_the_return_url() {
        let mut data = authorize_wallet(WalletData::NaveCheckout {});
        data.description = Some("Reserva 42".to_string());
        assert_eq!(
            NaveCharge::try_from(&data).unwrap().path(),
            "/payment_requests/ecommerce"
        );
        assert_eq!(
            body(&data).unwrap(),
            json!({
                "external_payment_id": ATTEMPT_ID,
                "seller": { "pos_id": POS_ID },
                "transactions": [{
                    "amount": { "currency": "ARS", "value": "1500.50" },
                    "products": [{
                        "name": "Reserva 42",
                        "description": "Reserva 42",
                        "quantity": 1,
                        "unit_price": { "currency": "ARS", "value": "1500.50" }
                    }]
                }],
                "additional_info": { "callback_url": RETURN_URL },
                "duration_time": 1800
            })
        );
    }

    #[test]
    fn a_qr_is_printed_only_when_the_account_has_one() {
        let mut data = authorize_wallet(WalletData::NaveQr {});
        let dynamic = body(&data).unwrap();
        assert_eq!(
            NaveCharge::try_from(&data).unwrap().path(),
            "/payment_requests/ecommerce"
        );
        assert_eq!(dynamic["seller"]["pos_id"], POS_ID);
        assert!(dynamic["transactions"][0].get("qr_amount").is_none());

        data.connector_meta_data = Some(Secret::new(
            json!({ "pos_id": POS_ID, "qr_pos_id": QR_POS_ID }),
        ));
        let printed = body(&data).unwrap();
        assert_eq!(
            NaveCharge::try_from(&data).unwrap().path(),
            "/payment_requests/static_qr"
        );
        assert_eq!(printed["seller"]["pos_id"], QR_POS_ID);
        assert_eq!(printed["transactions"][0]["qr_amount"], "close");
        assert_eq!(printed["duration_time"], 600);
        assert!(printed.get("additional_info").is_none());
    }

    #[test]
    fn a_terminal_charge_uses_its_own_pos_id_and_falls_back_to_the_store() {
        let mut data = authorize_wallet(WalletData::NavePoint {});
        let charge = NaveCharge::try_from(&data).unwrap();
        assert_eq!(charge.path(), "/payment_requests/smart_pos");
        assert!(charge.is_point());
        assert_eq!(body(&data).unwrap()["seller"]["pos_id"], POS_ID);
        data.connector_meta_data = Some(Secret::new(
            json!({ "pos_id": POS_ID, "point_pos_id": POINT_POS_ID }),
        ));
        let request = body(&data).unwrap();
        assert_eq!(request["seller"]["pos_id"], POINT_POS_ID);
        // The terminal rejects a product without a description.
        assert_eq!(
            request["transactions"][0]["products"][0]["description"],
            DEFAULT_PRODUCT_TEXT
        );
    }

    #[test]
    fn a_card_is_charged_directly_and_nothing_about_the_customer_is_made_up() {
        let data = authorize_card();
        assert_eq!(NaveCharge::try_from(&data).unwrap().path(), "/payments");
        let request = body(&data).unwrap();
        assert_eq!(request["external_payment_id"], ATTEMPT_ID);
        assert_eq!(request["seller"]["pos_id"], POS_ID);
        assert_eq!(
            request["payment_method"],
            json!({
                "installments": 1,
                "data_privacy": { "card_data": {
                    "pan": "4761229999000231",
                    "cvv": "078",
                    "expiration_month": 12,
                    "expiration_year": 2031,
                    "origin": "non_present",
                    "entry_mode": "manual"
                }}
            })
        );
        // One object on a card payment, not a list.
        assert_eq!(request["transactions"]["amount"]["value"], "1500.50");
        assert!(request.get("buyer").is_none());
        assert!(request.get("soft_descriptor").is_none());
        assert!(request["external_payment_datetime"]
            .as_str()
            .unwrap()
            .ends_with('Z'));
    }

    #[test]
    fn the_card_holder_is_sent_only_with_a_document_nave_takes() {
        let mut data = authorize_card();
        data.frm_metadata = Some(Secret::new(
            json!({ "doc_type": "D.N.I.", "doc_number": 12345678 }),
        ));
        let request = body(&data).unwrap();
        assert_eq!(
            request["payment_method"]["holder"],
            json!({
                "name": "Titular de ejemplo", "doc_type": "DNI", "doc_number": "12345678"
            })
        );
        assert_eq!(request["buyer"]["doc_type"], "DNI");

        data.frm_metadata = Some(Secret::new(
            json!({ "doc_type": "passport", "doc_number": "AB123456" }),
        ));
        let request = body(&data).unwrap();
        assert!(request["payment_method"].get("holder").is_none());
        assert!(request.get("buyer").is_none());
    }

    #[test]
    fn installments_come_from_the_payment_metadata() {
        let with = |installments: Value| {
            let mut data = authorize_card();
            data.request.metadata = Some(json!({ "installments": installments }));
            body(&data).map(|request| request["payment_method"]["installments"].clone())
        };
        assert_eq!(with(json!(6)).unwrap(), 6);
        assert_eq!(with(json!("3")).unwrap(), 3);
        assert_eq!(with(Value::Null).unwrap(), 1);
        for invalid in [json!(0), json!(-1), json!("many"), json!([3])] {
            assert!(with(invalid).is_err());
        }
    }

    #[test]
    fn what_nave_cannot_do_is_refused_before_charging() {
        let mut three_ds = authorize_card();
        three_ds.auth_type = enums::AuthenticationType::ThreeDs;
        assert!(matches!(
            body(&three_ds).unwrap_err().current_context(),
            errors::ConnectorError::NotSupported { .. }
        ));

        let mut dollars = authorize_card();
        dollars.request.currency = enums::Currency::USD;
        assert!(matches!(
            body(&dollars).unwrap_err().current_context(),
            errors::ConnectorError::CurrencyNotSupported { .. }
        ));

        let mut manual = authorize_wallet(WalletData::NaveCheckout {});
        manual.request.capture_method = Some(enums::CaptureMethod::Manual);
        assert!(matches!(
            body(&manual).unwrap_err().current_context(),
            errors::ConnectorError::NotSupported { .. }
        ));

        let mut without_cvv = card();
        without_cvv.card_cvc = Secret::new(String::new());
        assert!(matches!(
            body(&authorize(PaymentMethodData::Card(without_cvv)))
                .unwrap_err()
                .current_context(),
            errors::ConnectorError::MissingRequiredField { .. }
        ));

        let mut long_reference = authorize_card();
        long_reference.connector_request_reference_id = "p".repeat(37);
        assert!(matches!(
            body(&long_reference).unwrap_err().current_context(),
            errors::ConnectorError::MaxFieldLengthViolated {
                max_length: 36,
                received_length: 37,
                ..
            }
        ));

        assert!(NaveCharge::try_from(&authorize_wallet(WalletData::WompiCheckout {})).is_err());
    }

    fn created(kind: NaveRequestKind, response: Value) -> PaymentsAuthorizeRouterData {
        created_payment_request_response(
            serde_json::from_value(response).unwrap(),
            kind,
            authorize_wallet(WalletData::NaveCheckout {}),
        )
        .unwrap()
    }

    #[test]
    fn a_created_checkout_redirects_keeping_the_query() {
        let data = created(
            NaveRequestKind::Checkout,
            json!({
                "id": REQUEST_ID,
                "external_payment_id": ATTEMPT_ID,
                "checkout_url": format!("https://pay.example/nave/sdk?payment_request_id={REQUEST_ID}"),
                "qr_data": "00020101021"
            }),
        );
        assert_eq!(data.status, enums::AttemptStatus::AuthenticationPending);
        let parts = parts(&data);
        assert_eq!(parts.transaction_id.as_deref(), Some(REQUEST_ID));
        assert_eq!(
            parts.metadata.unwrap(),
            json!({ "nave_request_type": "checkout" })
        );
        match parts.redirection {
            Some(RedirectForm::Form {
                endpoint,
                method,
                form_fields,
            }) => {
                assert_eq!(endpoint.peek(), "https://pay.example/nave/sdk");
                assert_eq!(method, Method::Get);
                assert_eq!(form_fields["payment_request_id"].peek(), REQUEST_ID);
            }
            other => panic!("unexpected redirection {other:?}"),
        }
    }

    #[test]
    fn a_dynamic_qr_is_shown_and_a_printed_one_or_a_terminal_is_not() {
        let metadata = parts(&created(
            NaveRequestKind::DynamicQr,
            json!({ "id": REQUEST_ID, "qr_data": "00020101021" }),
        ))
        .metadata
        .unwrap();
        assert_eq!(metadata["nave_request_type"], "qr");
        assert_eq!(metadata["raw_qr_data"], "00020101021");
        assert!(metadata["image_data_url"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64"));
        let now_ms = date_time::now_unix_timestamp() * 1000;
        let shown_until = metadata["display_to_timestamp"].as_i64().unwrap();
        assert!((now_ms + 590_000..=now_ms + 600_000).contains(&shown_until));

        for (kind, request_type) in [
            (NaveRequestKind::StaticQr, "qr"),
            (NaveRequestKind::Point, "point"),
        ] {
            let data = created(kind, json!({ "id": REQUEST_ID }));
            let parts = parts(&data);
            assert_eq!(data.status, enums::AttemptStatus::AuthenticationPending);
            assert!(parts.redirection.is_none());
            assert_eq!(
                parts.metadata.unwrap(),
                json!({ "nave_request_type": request_type })
            );
        }
        assert!(is_point_attempt(Some(
            &json!({ "nave_request_type": "point" })
        )));
        assert!(!is_point_attempt(Some(
            &json!({ "nave_request_type": "qr" })
        )));
        assert!(!is_point_attempt(None));
    }

    #[test]
    fn a_checkout_without_its_url_is_an_error() {
        assert!(created_payment_request_response(
            serde_json::from_value(json!({ "id": REQUEST_ID })).unwrap(),
            NaveRequestKind::Checkout,
            authorize_wallet(WalletData::NaveCheckout {}),
        )
        .is_err());
    }

    #[test]
    fn an_approved_card_is_charged_with_its_receipt() {
        let data = card_payment_response(
            &payment("APPROVED", json!([purchase("APPROVED")])),
            authorize_card(),
            200,
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
        let parts = parts(&data);
        assert_eq!(parts.transaction_id.as_deref(), Some(PAYMENT_ID));
        assert_eq!(parts.reference.as_deref(), Some("PON410816299"));
        assert_eq!(
            parts.metadata.unwrap(),
            json!({
                "nave_payment_id": PAYMENT_ID,
                "authorization_code": "004873",
                "ticket_number": "4",
                "reference_number": "613417433197"
            })
        );
    }

    #[test]
    fn a_rejected_card_fails_although_nave_answers_200() {
        let data = card_payment_response(
            &payment("REJECTED", json!([purchase("REJECTED")])),
            authorize_card(),
            200,
        );
        assert_eq!(data.status, enums::AttemptStatus::Failure);
        let error = data.response.unwrap_err();
        assert_eq!(error.code, "reason_code_from_nave");
        assert_eq!(error.message, "Reason from Nave");
        assert_eq!(error.reason.as_deref(), Some("Gateway reason"));
        assert_eq!(
            error.network_decline_code.as_deref(),
            Some("reason_code_from_nave")
        );
        assert_eq!(error.attempt_status, Some(enums::AttemptStatus::Failure));
        assert_eq!(error.connector_transaction_id.as_deref(), Some(PAYMENT_ID));
    }

    #[test]
    fn a_card_without_a_known_outcome_stays_pending() {
        for status in ["PENDING", "SOMETHING_NEW"] {
            let data = card_payment_response(&payment(status, json!([])), authorize_card(), 200);
            assert_eq!(data.status, enums::AttemptStatus::Pending);
            assert!(data.response.is_ok());
        }
        // A body whose status cannot be read must not lose the charge either.
        for body in [
            json!({ "id": PAYMENT_ID }),
            json!({ "id": PAYMENT_ID, "status": 7, "transactions": null }),
        ] {
            let payment: NavePayment = serde_json::from_value(body).unwrap();
            let data = card_payment_response(&payment, authorize_card(), 200);
            assert_eq!(data.status, enums::AttemptStatus::Pending);
        }
    }

    // ---- sync ----------------------------------------------------------------------------

    #[test]
    fn a_sync_reads_the_payment_the_request_or_the_reference() {
        let target = |payment_method, id, metadata| {
            NaveSyncTarget::from(&sync(
                payment_method,
                enums::AttemptStatus::AuthenticationPending,
                id,
                metadata,
            ))
        };
        assert_eq!(
            target(
                enums::PaymentMethod::Wallet,
                Some(REQUEST_ID),
                Some(json!({ "nave_request_type": "checkout" }))
            ),
            NaveSyncTarget::PaymentRequest(REQUEST_ID.to_string())
        );
        assert_eq!(
            target(
                enums::PaymentMethod::Wallet,
                Some(REQUEST_ID),
                Some(json!({ "nave_request_type": "qr", "nave_payment_id": PAYMENT_ID }))
            ),
            NaveSyncTarget::Payment(PAYMENT_ID.to_string())
        );
        assert_eq!(
            target(enums::PaymentMethod::Card, Some(PAYMENT_ID), None),
            NaveSyncTarget::Payment(PAYMENT_ID.to_string())
        );
        assert_eq!(
            target(enums::PaymentMethod::Card, None, None),
            NaveSyncTarget::ExternalReference(ATTEMPT_ID.to_string())
        );
    }

    #[test]
    fn a_payment_request_waits_until_it_is_paid_or_ends() {
        use enums::AttemptStatus::{AuthenticationPending, Charged, Failure, Voided};
        let rejected = json!([{ "payment_id": PAYMENT_ID, "status": "REJECTED" }]);
        for (status, attempts, payments, expected) in [
            ("PENDING", 0, json!([]), AuthenticationPending),
            ("PROCESSED", 1, json!([]), AuthenticationPending),
            ("PROCESSING", 1, json!([]), AuthenticationPending),
            ("SOMETHING_NEW", 0, json!([]), AuthenticationPending),
            // The customer can try another card.
            (
                "FAILURE_PROCESSED",
                1,
                rejected.clone(),
                AuthenticationPending,
            ),
            ("FAILURE_PROCESSED", 5, rejected, Failure),
            ("EXPIRED", 0, json!([]), Failure),
            ("BLOCKED", 2, json!([]), Failure),
            ("DISABLED", 0, json!([]), Voided),
            ("SUCCESS_PROCESSED", 1, json!([]), Charged),
        ] {
            let request = payment_request(status, attempts, payments);
            let data = synced(
                sync(
                    enums::PaymentMethod::Wallet,
                    AuthenticationPending,
                    Some(REQUEST_ID),
                    Some(json!({ "nave_request_type": "checkout" })),
                ),
                NaveSyncResponse::PaymentRequest(request),
            );
            assert_eq!(data.status, expected, "{status}");
            assert_eq!(data.response.is_err(), expected == Failure, "{status}");
            if let Err(error) = &data.response {
                assert_eq!(error.code, status);
                assert_eq!(error.connector_transaction_id.as_deref(), Some(REQUEST_ID));
            }
        }
    }

    #[test]
    fn a_paid_request_stores_the_payment_and_keeps_what_the_attempt_had() {
        let data = synced(
            sync(
                enums::PaymentMethod::Wallet,
                enums::AttemptStatus::AuthenticationPending,
                Some(REQUEST_ID),
                Some(json!({ "nave_request_type": "point" })),
            ),
            NaveSyncResponse::PaymentRequest(payment_request(
                "SUCCESS_PROCESSED",
                2,
                json!([
                    { "payment_id": "another", "status": "REJECTED" },
                    { "payment_id": PAYMENT_ID, "status": { "name": "APPROVED" } }
                ]),
            )),
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
        let parts = parts(&data);
        // The attempt keeps the id it was created with.
        assert_eq!(parts.transaction_id.as_deref(), Some(REQUEST_ID));
        assert_eq!(
            parts.metadata.unwrap(),
            json!({ "nave_request_type": "point", "nave_payment_id": PAYMENT_ID })
        );
    }

    #[test]
    fn a_read_never_takes_back_a_charge() {
        let charged = || {
            sync(
                enums::PaymentMethod::Card,
                enums::AttemptStatus::Charged,
                Some(PAYMENT_ID),
                None,
            )
        };
        for status in ["REJECTED", "PENDING", "PURCHASE_REVERSED", "SOMETHING_NEW"] {
            let data = synced(
                charged(),
                NaveSyncResponse::Payment(Box::new(payment(status, json!([])))),
            );
            assert_eq!(data.status, enums::AttemptStatus::Charged, "{status}");
            assert!(data.response.is_ok());
        }
        let data = synced(
            charged(),
            NaveSyncResponse::PaymentRequest(payment_request("EXPIRED", 0, json!([]))),
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
        // Never charged: a reversal is a failure and there is nothing to refund.
        let data = synced(
            sync(
                enums::PaymentMethod::Card,
                enums::AttemptStatus::Pending,
                Some(PAYMENT_ID),
                None,
            ),
            NaveSyncResponse::Payment(Box::new(payment("PURCHASE_REVERSED", json!([])))),
        );
        assert_eq!(data.status, enums::AttemptStatus::Failure);
        assert!(activity(&data).is_none());
    }

    #[test]
    fn a_lookup_by_reference_recovers_a_charge_that_was_never_answered() {
        let list = |payments: Value| {
            NaveSyncResponse::Payments(
                serde_json::from_value(json!({ "payments": payments })).unwrap(),
            )
        };
        let entry = |id: &str, status: &str| json!({ "id": id, "payment_code": "TKK324831019", "status": { "name": status } });
        let lost = |payment_method| sync(payment_method, enums::AttemptStatus::Pending, None, None);

        // Nothing listed yet proves nothing.
        let data = synced(lost(enums::PaymentMethod::Card), list(json!([])));
        assert_eq!(data.status, enums::AttemptStatus::Pending);
        assert!(parts(&data).transaction_id.is_none());

        // The reference is not unique: the paid one decides, wherever it is.
        let data = synced(
            lost(enums::PaymentMethod::Card),
            list(json!([
                entry(PAYMENT_ID, "APPROVED"),
                entry("another", "REJECTED")
            ])),
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
        let found = parts(&data);
        assert_eq!(found.transaction_id.as_deref(), Some(PAYMENT_ID));
        assert_eq!(
            found.metadata.unwrap(),
            json!({ "nave_payment_id": PAYMENT_ID })
        );

        let rejected = list(json!([entry(PAYMENT_ID, "REJECTED")]));
        let data = synced(lost(enums::PaymentMethod::Card), rejected);
        assert_eq!(data.status, enums::AttemptStatus::Failure);
        // A payment request can be paid again after a rejection, with a payment of another id:
        // the attempt must not hold on to this one.
        for status in ["PENDING", "REJECTED"] {
            let data = synced(
                lost(enums::PaymentMethod::Wallet),
                list(json!([entry(PAYMENT_ID, status)])),
            );
            assert_eq!(data.status, enums::AttemptStatus::Pending);
            let left = parts(&data);
            assert!(left.transaction_id.is_none());
            assert!(left.metadata.is_none());
        }
        let data = synced(
            lost(enums::PaymentMethod::Wallet),
            list(json!([entry(PAYMENT_ID, "APPROVED")])),
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
    }

    // ---- refunds and chargebacks reported by a sync ----------------------------------------

    fn synced_payment(status: &str, transactions: Value) -> PaymentsSyncRouterData {
        synced(
            sync(
                enums::PaymentMethod::Card,
                enums::AttemptStatus::Charged,
                Some(PAYMENT_ID),
                None,
            ),
            NaveSyncResponse::Payment(Box::new(payment(status, transactions))),
        )
    }

    #[test]
    fn only_approved_refunds_are_reported() {
        let data = synced_payment(
            "PARTIALLY_REFUNDED",
            json!([
                purchase("APPROVED"),
                transaction(
                    REFUND_ID,
                    "PARTIAL_REFUND",
                    "20.50",
                    "APPROVED",
                    "2026-05-15"
                ),
                transaction(
                    "rejected",
                    "PARTIAL_REFUND",
                    "30.00",
                    "REJECTED",
                    "2026-05-16"
                ),
                transaction(
                    "cancel",
                    "PARTIAL_CANCEL",
                    "10.00",
                    "APPROVED",
                    "2026-05-17"
                )
            ]),
        );
        assert_eq!(data.status, enums::AttemptStatus::Charged);
        let activity = activity(&data).unwrap();
        let refunds: Vec<_> = activity
            .refunds
            .iter()
            .map(|refund| {
                assert_eq!(refund.status, enums::RefundStatus::Success);
                assert!(!refund.amount_is_remaining_balance);
                (
                    refund.connector_refund_id.as_str(),
                    refund.amount.get_amount_as_i64(),
                )
            })
            .collect();
        assert_eq!(refunds, vec![(REFUND_ID, 2050), ("cancel", 1000)]);
        assert!(activity.dispute.is_none());
        assert!(
            self::activity(&synced_payment("APPROVED", json!([purchase("APPROVED")]))).is_none()
        );
    }

    #[test]
    fn a_reversed_charge_is_reported_as_a_refund_of_what_is_left() {
        let data = synced_payment("PURCHASE_REVERSED", json!([purchase("APPROVED")]));
        let refund = &activity(&data).unwrap().refunds[0];
        assert_eq!(refund.connector_refund_id, format!("reversal_{PAYMENT_ID}"));
        assert!(refund.amount_is_remaining_balance);
        // Stored as `ref_nave_<id>`, in a column of 64 characters.
        assert!(format!("ref_nave_{}", refund.connector_refund_id).len() <= 64);
    }

    #[test]
    fn a_chargeback_is_reported_without_touching_the_charge() {
        for (status, expected) in [
            ("CHARGEBACK_REVIEW", enums::DisputeStatus::DisputeOpened),
            ("CHARGED_BACK", enums::DisputeStatus::DisputeLost),
        ] {
            let data = synced_payment(status, json!([purchase("APPROVED")]));
            assert_eq!(data.status, enums::AttemptStatus::Charged);
            let dispute = activity(&data).unwrap().dispute.as_ref().unwrap();
            assert_eq!(dispute.status, expected);
            assert_eq!(dispute.connector_dispute_id, PAYMENT_ID);
            assert_eq!(dispute.connector_status, status);
            assert_eq!(dispute.amount, MinorUnit::new(10_000));
        }
    }

    // ---- refunds -------------------------------------------------------------------------

    fn refund<F>(minor_refund_amount: i64) -> RefundsRouterData<F> {
        router_data(
            refund_request_data(minor_refund_amount),
            enums::AttemptStatus::Charged,
            enums::PaymentMethod::Card,
        )
    }

    #[test]
    fn a_full_refund_sends_no_amount() {
        let body = |minor_refund_amount: i64, value: &str| {
            let data = refund::<Execute>(minor_refund_amount);
            serde_json::to_value(NaveRefundRequest::from(&NaveRouterData::from((
                major_amount(value),
                &data,
            ))))
            .unwrap()
        };
        assert_eq!(body(10_000, "100.00"), json!({}));
        assert_eq!(
            body(2_050, "20.50"),
            json!({ "amount": { "currency": "ARS", "value": "20.50" } })
        );
    }

    #[test]
    fn only_a_checkout_and_a_dynamic_qr_need_the_answer_to_be_paid() {
        let online_store = json!({ "pos_id": POS_ID });
        let printed_qr = json!({ "pos_id": POS_ID, "qr_pos_id": QR_POS_ID });
        let needs_the_answer = |payment_method_data: PaymentMethodData, account: &Value| {
            is_payable_only_with_the_answer(
                &payment_method_data,
                &Some(Secret::new(account.clone())),
            )
        };
        let wallet = PaymentMethodData::Wallet;

        assert!(needs_the_answer(
            wallet(WalletData::NaveCheckout {}),
            &online_store
        ));
        // The checkout is the hosted page even when the merchant has a printed QR.
        assert!(needs_the_answer(
            wallet(WalletData::NaveCheckout {}),
            &printed_qr
        ));
        assert!(needs_the_answer(
            wallet(WalletData::NaveQr {}),
            &online_store
        ));

        // The customer may be paying these without our help.
        assert!(!needs_the_answer(
            wallet(WalletData::NaveQr {}),
            &printed_qr
        ));
        assert!(!needs_the_answer(
            wallet(WalletData::NavePoint {}),
            &online_store
        ));
        assert!(!needs_the_answer(
            PaymentMethodData::Card(card()),
            &online_store
        ));
    }

    #[test]
    fn the_idempotency_key_is_stable_and_fits() {
        assert_eq!(refund_idempotency_key("ref_1"), "ref_1");
        let long = "ref_".repeat(16);
        let key = refund_idempotency_key(&long);
        assert_eq!(key.len(), 36);
        assert_eq!(key, refund_idempotency_key(&long));
        assert_ne!(key, refund_idempotency_key(&format!("{long}x")));
    }

    #[test]
    fn a_refund_goes_to_the_payment_and_never_to_its_request() {
        let mut data = refund::<Execute>(10_000);
        assert_eq!(refundable_payment_id(&data).unwrap(), PAYMENT_ID);
        data.request.connector_transaction_id = REQUEST_ID.to_string();
        data.request.connector_metadata = Some(json!({ "nave_request_type": "checkout" }));
        assert!(refundable_payment_id(&data).is_err());
        data.request.connector_metadata =
            Some(json!({ "nave_request_type": "checkout", "nave_payment_id": PAYMENT_ID }));
        assert_eq!(refundable_payment_id(&data).unwrap(), PAYMENT_ID);
    }

    fn now() -> String {
        date_time::now().assume_utc().format(&Rfc3339).unwrap()
    }

    fn older_refund() -> Value {
        let date = "2026-05-15T20:14:57.491Z";
        transaction("older", "PARTIAL_REFUND", "20.50", "APPROVED", date)
    }

    fn access_token() -> AccessToken {
        AccessToken {
            token: Secret::new("sample_token".to_string()),
            expires: 60,
        }
    }

    #[test]
    fn a_refund_is_the_newest_transaction_of_its_amount() {
        let execute = |transactions: Value| {
            executed_refund_response(
                &payment("PARTIALLY_REFUNDED", transactions),
                refund::<Execute>(2_050),
                200,
            )
        };
        let older = older_refund();
        let newest = |status| transaction(REFUND_ID, "PARTIAL_REFUND", "20.50", status, &now());

        let response = execute(json!([newest("APPROVED"), purchase("APPROVED"), older]))
            .response
            .unwrap();
        assert_eq!(response.connector_refund_id, REFUND_ID);
        assert_eq!(response.refund_status, enums::RefundStatus::Success);

        // An earlier refund of the same amount must not make a rejected one look approved.
        let error = execute(json!([older, newest("REJECTED")]))
            .response
            .unwrap_err();
        assert_eq!(error.code, "transaction_code");
        assert_eq!(error.status_code, 200);

        let response = execute(json!([older, newest("PENDING")])).response.unwrap();
        assert_eq!(response.refund_status, enums::RefundStatus::Pending);

        // Accepted but not listed: a 5xx keeps it pending in the router, without an id. An earlier
        // refund of the same amount, or one without a readable date, is not proof of this one.
        let undated = transaction("undated", "PARTIAL_REFUND", "20.50", "APPROVED", "today");
        for listed in [
            json!([purchase("APPROVED")]),
            json!([purchase("APPROVED"), older]),
            json!([purchase("APPROVED"), undated]),
        ] {
            let error = execute(listed).response.unwrap_err();
            assert_eq!(error.code, "REFUND_NOT_LISTED");
            assert!((500..=511).contains(&error.status_code));
        }
    }

    #[test]
    fn a_refund_request_carries_its_idempotency_key() {
        let mut data = refund::<Execute>(2_050);
        data.access_token = Some(access_token());
        let headers = ConnectorIntegration::<Execute, _, _>::get_headers(
            Nave::new(),
            &data,
            &Connectors::default(),
        )
        .unwrap();
        assert!(headers.contains(&(
            IDEMPOTENCY_KEY_HEADER.to_string(),
            "ref_nave_1".to_string().into()
        )));
    }

    #[test]
    fn a_refund_without_an_id_is_not_asked_for() {
        let mut data = refund::<RSync>(2_050);
        data.access_token = Some(access_token());
        let request = ConnectorIntegration::<RSync, _, _>::build_request(
            Nave::new(),
            &data,
            &Connectors::default(),
        );
        assert!(request.unwrap().is_none());
    }

    #[test]
    fn a_refund_sync_reads_its_own_transaction() {
        let sync = |id: Option<&str>, transactions: Value| {
            let mut data = refund::<RSync>(2_050);
            data.request.connector_refund_id = id.map(str::to_string);
            synced_refund_response(&payment("PARTIALLY_REFUNDED", transactions), data)
                .map(|data| data.response.unwrap().refund_status)
        };
        let listed = |status| {
            json!([transaction(
                REFUND_ID,
                "PARTIAL_REFUND",
                "20.50",
                status,
                "2026-05-15"
            )])
        };
        for (status, expected) in [
            ("APPROVED", enums::RefundStatus::Success),
            ("REJECTED", enums::RefundStatus::Failure),
            ("PENDING", enums::RefundStatus::Pending),
        ] {
            assert_eq!(sync(Some(REFUND_ID), listed(status)).unwrap(), expected);
        }
        // Not listed: the refund keeps the status it had.
        assert_eq!(
            sync(Some("another"), listed("APPROVED")).unwrap(),
            enums::RefundStatus::Pending
        );
        assert!(sync(None, listed("APPROVED")).is_err());
    }

    #[test]
    fn an_uncertain_refund_error_keeps_it_pending() {
        let status_code = |code: &str| {
            let error: NaveErrorResponse =
                serde_json::from_value(json!({ "message": code, "detail": "Detail" })).unwrap();
            keep_uncertain_refund_pending(error.into_error_response(409)).status_code
        };
        for code in UNCERTAIN_REFUND_CODES {
            assert!((500..=511).contains(&status_code(code)));
        }
        assert_eq!(status_code("REFUND_PERIOD_EXPIRED"), 409);
    }

    #[test]
    fn an_unexpected_nested_field_keeps_the_payment_status() {
        for transactions in [
            json!("none"),
            json!([{ "id": PURCHASE_ID, "amount": "100.00" }]),
            json!([{ "id": PURCHASE_ID, "auth_data": "APPROVED" }]),
            json!([{ "id": PURCHASE_ID, "auth_data": { "status": "APPROVED", "ticket": 4 } }]),
        ] {
            let payment: NavePayment = serde_json::from_value(json!({
                "id": PAYMENT_ID,
                "status": { "name": "APPROVED" },
                "transactions": transactions
            }))
            .unwrap();
            assert_eq!(payment.state(), NavePaymentState::Paid);
        }
    }

    // ---- cancel, errors and notifications --------------------------------------------------

    fn cancel_url(
        payment_method: enums::PaymentMethod,
        connector_meta: Option<Value>,
    ) -> CustomResult<String, errors::ConnectorError> {
        let request = PaymentsCancelData {
            amount: None,
            currency: Some(enums::Currency::ARS),
            connector_transaction_id: REQUEST_ID.to_string(),
            cancellation_reason: None,
            connector_meta,
            browser_info: None,
            metadata: None,
            minor_amount: None,
            webhook_url: None,
            capture_method: None,
            split_payments: None,
            merchant_order_reference_id: None,
            payment_method_type: None,
            feature_metadata: None,
            payment_method_data: None,
            mandate_id: None,
        };
        let mut connectors = Connectors::default();
        connectors.nave.sandbox_base_url = "https://sandbox.example".to_string();
        ConnectorIntegration::<Void, _, _>::get_url(
            Nave::new(),
            &router_data(request, enums::AttemptStatus::Pending, payment_method),
            &connectors,
        )
    }

    #[test]
    fn only_a_payment_request_can_be_cancelled() {
        let url = format!("https://sandbox.example/payment_requests/{REQUEST_ID}");
        let checkout = json!({ "nave_request_type": "checkout" });
        assert_eq!(
            cancel_url(enums::PaymentMethod::Wallet, Some(checkout)).unwrap(),
            url
        );
        assert_eq!(cancel_url(enums::PaymentMethod::Wallet, None).unwrap(), url);

        // Its id is the one of a payment: "not found" would void a card that may be charged.
        assert!(matches!(
            cancel_url(enums::PaymentMethod::Card, None)
                .unwrap_err()
                .current_context(),
            errors::ConnectorError::NotSupported { .. }
        ));
    }

    #[test]
    fn a_refused_cancel_voids_only_what_nobody_can_pay() {
        for code in ["payment_request_is_disabled", "not_found"] {
            assert_eq!(
                attempt_status_after_refused_cancel(code),
                Some(enums::AttemptStatus::Voided)
            );
        }
        for code in ["payment_request_delete_failed", "access_denied", "500"] {
            assert_eq!(attempt_status_after_refused_cancel(code), None);
        }
        assert_eq!(
            serde_json::to_value(NaveCancelRequest::default()).unwrap()["reason"]["code"],
            "disabled_from_saas"
        );
    }

    #[test]
    fn every_documented_error_shape_gives_a_code_and_a_message() {
        for (body, code, message, reason) in [
            (
                json!({ "code": "access_denied", "message": "Unauthorized", "severity": "HIGH" }),
                "access_denied",
                "Unauthorized",
                Some("Unauthorized"),
            ),
            (
                json!({ "message": "REFUND_PERIOD_EXPIRED", "detail": "The period expired" }),
                "REFUND_PERIOD_EXPIRED",
                "The period expired",
                Some("The period expired"),
            ),
            (
                json!({ "code": "invalid_request", "detail": ["seller.pos_id is required"] }),
                "invalid_request",
                r#"["seller.pos_id is required"]"#,
                Some(r#"["seller.pos_id is required"]"#),
            ),
            (
                json!({ "message": "Something went wrong" }),
                "422",
                "Something went wrong",
                Some("Something went wrong"),
            ),
            (json!({}), "422", NO_ERROR_MESSAGE, None),
        ] {
            let error = serde_json::from_value::<NaveErrorResponse>(body)
                .unwrap()
                .into_error_response(422);
            assert_eq!(error.code, code);
            assert_eq!(error.message, message);
            assert_eq!(error.reason.as_deref(), reason);
            assert_eq!(error.status_code, 422);
        }
    }

    #[test]
    fn a_notification_is_matched_by_the_reference_we_sent() {
        let reference = |body: Value| {
            serde_json::from_value::<NaveWebhookBody>(body)
                .unwrap()
                .external_reference()
        };
        assert_eq!(
            reference(json!({
                "payment_id": PAYMENT_ID,
                "payment_check_url": "https://attacker.example/payments/1",
                "external_payment_id": ATTEMPT_ID
            }))
            .as_deref(),
            Some(ATTEMPT_ID)
        );
        assert_eq!(
            reference(json!({
                "payment_request_id": REQUEST_ID,
                "status": "DISABLED",
                "disabled_reason": "low_battery",
                "external_payment_id": ATTEMPT_ID
            }))
            .as_deref(),
            Some(ATTEMPT_ID)
        );
        assert_eq!(reference(json!({ "payment_id": PAYMENT_ID })), None);
        assert_eq!(reference(json!({ "external_payment_id": " " })), None);
    }
}
