#[cfg(feature = "payouts")]
use api_models::payouts::{PayoutMethodData, Wallet as WalletPayout};
use api_models::{
    enums,
    payments::{
        NextActionCall, PaypalCaptureMethod, PaypalSessionTokenResponse, SdkNextAction,
        SessionToken,
    },
    webhooks::IncomingWebhookEvent,
};
use base64::Engine;
use common_enums::enums as storage_enums;
use common_utils::{
    consts,
    errors::CustomResult,
    pii::Email,
    request::Method,
    types::{AmountConvertor, StringMajorUnit},
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    payment_method_data::{
        BankDebitData, BankRedirectData, BankTransferData, CardRedirectData, GiftCardData,
        PayLaterData, PaymentMethodData, VoucherData, WalletData,
    },
    router_data::{
        AccessToken, AdditionalPaymentMethodConnectorResponse, ConnectorAuthType,
        ConnectorReportedActivity, ConnectorReportedRefund, ConnectorResponseData, ErrorResponse,
        ExtendedAuthorizationResponseData, FeatureData, RouterData,
    },
    router_flow_types::{
        payments::{Authorize, PostSessionTokens},
        refunds::{Execute, RSync},
        CreateOrder, PreAuthenticate, VerifyWebhookSource,
    },
    router_request_types::{
        CompleteAuthorizeData, CreateOrderRequestData, PaymentsAuthorizeData,
        PaymentsIncrementalAuthorizationData, PaymentsPostSessionTokensData,
        PaymentsPreAuthenticateData, PaymentsSyncData, ResponseId, VerifyWebhookSourceRequestData,
    },
    router_response_types::{
        MandateReference, PaymentsResponseData, RedirectForm, RefundsResponseData,
        VerifyWebhookSourceResponseData, VerifyWebhookStatus,
    },
    types::{
        CreateOrderRouterData, OrderDetailsWithAmount, PaymentsAuthorizeRouterData,
        PaymentsCaptureRouterData, PaymentsExtendAuthorizationRouterData,
        PaymentsIncrementalAuthorizationRouterData, PaymentsPostSessionTokensRouterData,
        PaymentsPreAuthenticateRouterData, PaymentsSessionRouterData, PaymentsSyncRouterData,
        RefreshTokenRouterData, RefundsRouterData, SdkSessionUpdateRouterData,
        SetupMandateRouterData, VerifyWebhookSourceRouterData,
    },
};
#[cfg(feature = "payouts")]
use hyperswitch_domain_models::{
    router_flow_types::PoFulfill, router_response_types::PayoutsResponseData,
    types::PayoutsRouterData,
};
use hyperswitch_interfaces::{
    consts::{NO_ERROR_CODE, NO_ERROR_MESSAGE},
    errors,
};
use hyperswitch_masking::{ExposeInterface, PeekInterface, Secret};
use serde::{Deserialize, Serialize};
use time::PrimitiveDateTime;
use url::Url;
use utils::ForeignTryFrom;

#[cfg(feature = "payouts")]
use crate::{constants, types::PayoutsResponseRouterData};
use crate::{
    types::{
        PaymentsCaptureResponseRouterData, PaymentsExtendAuthorizationResponseRouterData,
        PaymentsResponseRouterData, PaymentsSessionResponseRouterData,
        PaymentsSyncResponseRouterData, RefundsResponseRouterData, ResponseRouterData,
    },
    utils::{
        self, is_payment_failure, missing_field_err, to_connector_meta, AccessTokenRequestInfo,
        AddressDetailsData, CardData, PaymentsAuthorizeRequestData,
        PaymentsPostSessionTokensRequestData, RouterData as OtherRouterData,
    },
};

trait GetRequestIncrementalAuthorization {
    fn get_request_incremental_authorization(&self) -> Option<bool>;
}

impl GetRequestIncrementalAuthorization for PaymentsAuthorizeData {
    fn get_request_incremental_authorization(&self) -> Option<bool> {
        Some(self.request_incremental_authorization)
    }
}

impl GetRequestIncrementalAuthorization for CompleteAuthorizeData {
    fn get_request_incremental_authorization(&self) -> Option<bool> {
        None
    }
}

impl GetRequestIncrementalAuthorization for PaymentsSyncData {
    fn get_request_incremental_authorization(&self) -> Option<bool> {
        None
    }
}

/// Connector level metadata for Paypal, validated at the time of merchant connector account
/// creation. Contains the `enable_stc` switch for the Set Transaction Context (STC)
/// preprocessing call (PayPal's Risk-as-a-Service API).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PaypalConnectorMetadataObject {
    pub enable_stc: Option<bool>,
}

impl TryFrom<&Option<common_utils::pii::SecretSerdeValue>> for PaypalConnectorMetadataObject {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        meta_data: &Option<common_utils::pii::SecretSerdeValue>,
    ) -> Result<Self, Self::Error> {
        match meta_data {
            Some(metadata) => utils::to_connector_meta_from_secret::<Self>(Some(metadata.clone()))
                .change_context(errors::ConnectorError::InvalidConnectorConfig {
                    config: "metadata",
                }),
            None => Ok(Self::default()),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalRouterData<T> {
    pub amount: StringMajorUnit,
    pub shipping_cost: Option<StringMajorUnit>,
    pub order_tax_amount: Option<StringMajorUnit>,
    pub order_amount: Option<StringMajorUnit>,
    pub router_data: T,
}

impl<T>
    TryFrom<(
        StringMajorUnit,
        Option<StringMajorUnit>,
        Option<StringMajorUnit>,
        Option<StringMajorUnit>,
        T,
    )> for PaypalRouterData<T>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (amount, shipping_cost, order_tax_amount, order_amount, item): (
            StringMajorUnit,
            Option<StringMajorUnit>,
            Option<StringMajorUnit>,
            Option<StringMajorUnit>,
            T,
        ),
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            amount,
            shipping_cost,
            order_tax_amount,
            order_amount,
            router_data: item,
        })
    }
}

mod webhook_headers {
    pub const PAYPAL_TRANSMISSION_ID: &str = "paypal-transmission-id";
    pub const PAYPAL_TRANSMISSION_TIME: &str = "paypal-transmission-time";
    pub const PAYPAL_TRANSMISSION_SIG: &str = "paypal-transmission-sig";
    pub const PAYPAL_CERT_URL: &str = "paypal-cert-url";
    pub const PAYPAL_AUTH_ALGO: &str = "paypal-auth-algo";
}
pub mod auth_headers {
    pub const PAYPAL_PARTNER_ATTRIBUTION_ID: &str = "PayPal-Partner-Attribution-Id";
    /// PXSOL partner attribution id (BN code) sent on every PayPal API call.
    pub const PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE: &str = "PXSOL_SP_CMReservas";
    pub const PREFER: &str = "Prefer";
    pub const PAYPAL_REQUEST_ID: &str = "PayPal-Request-Id";
    pub const PAYPAL_CLIENT_METADATA_ID: &str = "PAYPAL-CLIENT-METADATA-ID";
    pub const PAYPAL_AUTH_ASSERTION: &str = "PayPal-Auth-Assertion";
}

const ORDER_QUANTITY: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
pub enum PaypalPaymentIntent {
    Capture,
    Authorize,
    Authenticate,
    #[serde(other)]
    Unknown,
}

#[derive(Default, Debug, Clone, Serialize, Eq, PartialEq, Deserialize)]
pub struct OrderAmount {
    pub currency_code: storage_enums::Currency,
    pub value: StringMajorUnit,
}

#[derive(Default, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct OrderRequestAmount {
    pub currency_code: storage_enums::Currency,
    pub value: StringMajorUnit,
    pub breakdown: AmountBreakdown,
}

impl From<&PaypalRouterData<&PaymentsAuthorizeRouterData>> for OrderRequestAmount {
    fn from(item: &PaypalRouterData<&PaymentsAuthorizeRouterData>) -> Self {
        Self {
            currency_code: item.router_data.request.currency,
            value: item.amount.clone(),
            breakdown: AmountBreakdown {
                item_total: OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item.amount.clone(),
                },
                tax_total: None,
                shipping: Some(OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item
                        .shipping_cost
                        .clone()
                        .unwrap_or(StringMajorUnit::zero()),
                }),
            },
        }
    }
}

impl TryFrom<&PaypalRouterData<&PaymentsPostSessionTokensRouterData>> for OrderRequestAmount {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PaymentsPostSessionTokensRouterData>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            currency_code: item.router_data.request.currency,
            value: item.amount.clone(),
            breakdown: AmountBreakdown {
                item_total: OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item.order_amount.clone().ok_or(
                        errors::ConnectorError::MissingRequiredField {
                            field_name: "order_amount".into(),
                        },
                    )?,
                },
                tax_total: None,
                shipping: Some(OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item
                        .shipping_cost
                        .clone()
                        .unwrap_or(StringMajorUnit::zero()),
                }),
            },
        })
    }
}

impl TryFrom<&PaypalRouterData<&SdkSessionUpdateRouterData>> for OrderRequestAmount {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaypalRouterData<&SdkSessionUpdateRouterData>) -> Result<Self, Self::Error> {
        Ok(Self {
            currency_code: item.router_data.request.currency,
            value: item.amount.clone(),
            breakdown: AmountBreakdown {
                item_total: OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item.order_amount.clone().ok_or(
                        errors::ConnectorError::MissingRequiredField {
                            field_name: "order_amount".into(),
                        },
                    )?,
                },
                tax_total: Some(OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item.order_tax_amount.clone().ok_or(
                        errors::ConnectorError::MissingRequiredField {
                            field_name: "order_tax_amount".into(),
                        },
                    )?,
                }),
                shipping: Some(OrderAmount {
                    currency_code: item.router_data.request.currency,
                    value: item
                        .shipping_cost
                        .clone()
                        .unwrap_or(StringMajorUnit::zero()),
                }),
            },
        })
    }
}

#[derive(Default, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct AmountBreakdown {
    item_total: OrderAmount,
    tax_total: Option<OrderAmount>,
    shipping: Option<OrderAmount>,
}

#[derive(Default, Debug, Serialize, Eq, PartialEq)]
pub struct PurchaseUnitRequest {
    reference_id: Option<String>, //reference for an item in purchase_units
    invoice_id: Option<String>, //The API caller-provided external invoice number for this order. Appears in both the payer's transaction history and the emails that the payer receives.
    custom_id: Option<String>,  //Used to reconcile client transactions with PayPal transactions.
    amount: OrderRequestAmount,
    #[serde(skip_serializing_if = "Option::is_none")]
    payee: Option<Payee>,
    shipping: Option<ShippingAddress>,
    items: Vec<ItemDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

#[derive(Default, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct Payee {
    merchant_id: Secret<String>,
}

/// Maximum length PayPal accepts for an item name and a purchase unit description.
const PAYPAL_MAX_TEXT_LENGTH: usize = 127;

/// Truncates to PayPal's limit counting characters, so multi-byte characters are never split.
fn truncate_to_paypal_limit(text: &str) -> String {
    text.chars().take(PAYPAL_MAX_TEXT_LENGTH).collect()
}

/// Item name for the order created through post session tokens: the first product name when the
/// merchant provided one, otherwise the generic invoice text.
fn get_post_session_tokens_item_name(
    order_details: Option<&[OrderDetailsWithAmount]>,
    connector_request_reference_id: &str,
) -> String {
    order_details
        .and_then(|details| details.first())
        .map(|detail| detail.product_name.trim())
        .filter(|name| !name.is_empty())
        .map(truncate_to_paypal_limit)
        .unwrap_or_else(|| format!("Payment for invoice {connector_request_reference_id}"))
}

/// Without a shipping address there is nothing to ship (e.g. a hotel booking), so PayPal must not
/// ask the buyer for one. With an address, keep letting PayPal use the buyer's file as before.
fn get_shipping_preference(has_shipping_address: bool) -> ShippingPreference {
    if has_shipping_address {
        ShippingPreference::GetFromFile
    } else {
        ShippingPreference::NoShipping
    }
}

#[derive(Default, Debug, Serialize, Eq, PartialEq)]
pub struct ItemDetails {
    name: String,
    quantity: u16,
    unit_amount: OrderAmount,
    tax: Option<OrderAmount>,
}

impl From<&PaypalRouterData<&PaymentsAuthorizeRouterData>> for ItemDetails {
    fn from(item: &PaypalRouterData<&PaymentsAuthorizeRouterData>) -> Self {
        Self {
            name: format!(
                "Payment for invoice {}",
                item.router_data.connector_request_reference_id
            ),
            quantity: ORDER_QUANTITY,
            unit_amount: OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.amount.clone(),
            },
            tax: None,
        }
    }
}

impl TryFrom<&PaypalRouterData<&PaymentsPostSessionTokensRouterData>> for ItemDetails {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PaymentsPostSessionTokensRouterData>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            name: get_post_session_tokens_item_name(
                item.router_data.request.order_details.as_deref(),
                &item.router_data.connector_request_reference_id,
            ),
            quantity: ORDER_QUANTITY,
            unit_amount: OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.order_amount.clone().ok_or(
                    errors::ConnectorError::MissingRequiredField {
                        field_name: "order_amount".into(),
                    },
                )?,
            },
            tax: None,
        })
    }
}

impl TryFrom<&PaypalRouterData<&SdkSessionUpdateRouterData>> for ItemDetails {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaypalRouterData<&SdkSessionUpdateRouterData>) -> Result<Self, Self::Error> {
        Ok(Self {
            name: format!(
                "Payment for invoice {}",
                item.router_data.connector_request_reference_id
            ),
            quantity: ORDER_QUANTITY,
            unit_amount: OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.order_amount.clone().ok_or(
                    errors::ConnectorError::MissingRequiredField {
                        field_name: "order_amount".into(),
                    },
                )?,
            },
            tax: Some(OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.order_tax_amount.clone().ok_or(
                    errors::ConnectorError::MissingRequiredField {
                        field_name: "order_tax_amount".into(),
                    },
                )?,
            }),
        })
    }
}

#[derive(Default, Debug, Serialize, Eq, PartialEq, Deserialize)]
pub struct Address {
    address_line_1: Option<Secret<String>>,
    postal_code: Option<Secret<String>>,
    country_code: enums::CountryAlpha2,
    admin_area_2: Option<String>,
}

#[derive(Default, Debug, Serialize, Eq, PartialEq)]
pub struct ShippingAddress {
    address: Option<Address>,
    name: Option<ShippingName>,
}

impl From<&PaypalRouterData<&PaymentsAuthorizeRouterData>> for ShippingAddress {
    fn from(item: &PaypalRouterData<&PaymentsAuthorizeRouterData>) -> Self {
        Self {
            address: get_address_info(item.router_data.get_optional_shipping()),
            name: Some(ShippingName {
                full_name: item
                    .router_data
                    .get_optional_shipping()
                    .and_then(|inner_data| inner_data.address.as_ref())
                    .and_then(|inner_data| inner_data.first_name.clone()),
            }),
        }
    }
}

impl From<&PaypalRouterData<&PaymentsPostSessionTokensRouterData>> for ShippingAddress {
    fn from(item: &PaypalRouterData<&PaymentsPostSessionTokensRouterData>) -> Self {
        Self {
            address: get_address_info(item.router_data.get_optional_shipping()),
            name: Some(ShippingName {
                full_name: item
                    .router_data
                    .get_optional_shipping()
                    .and_then(|inner_data| inner_data.address.as_ref())
                    .and_then(|inner_data| inner_data.first_name.clone()),
            }),
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PaypalUpdateOrderRequest(Vec<Operation>);

impl PaypalUpdateOrderRequest {
    pub fn get_inner_value(self) -> Vec<Operation> {
        self.0
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Operation {
    pub op: PaypalOperationType,
    pub path: String,
    pub value: Value,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone)]
#[serde(rename_all = "lowercase")]
pub enum PaypalOperationType {
    Add,
    Remove,
    Replace,
    Move,
    Copy,
    Test,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Value {
    Amount(OrderRequestAmount),
    Items(Vec<ItemDetails>),
}

#[derive(Default, Debug, Serialize, Eq, PartialEq)]
pub struct ShippingName {
    full_name: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
pub struct CardRequestStruct {
    billing_address: Option<Address>,
    expiry: Option<Secret<String>>,
    name: Option<Secret<String>>,
    number: Option<cards::CardNumber>,
    security_code: Option<Secret<String>>,
    attributes: Option<CardRequestAttributes>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultStruct {
    vault_id: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attributes: Option<VaultRequestAttributes>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultRequestAttributes {
    customer: Option<CustomerRequestData>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CustomerRequestData {
    merchant_customer_id: Option<common_utils::id_type::CustomerId>,
}

/// PayPal keeps legacy Billing Agreements in a different namespace from Vault v3 tokens, and
/// accepts them on their own field rather than as a `vault_id`. Billing connectors such as
/// Chargebee hand us the agreement id for stored PayPal payment methods, so a mandate payment
/// has to be able to charge either kind of credential.
#[derive(Debug, Serialize, Deserialize)]
pub struct BillingAgreementStruct {
    billing_agreement_id: Secret<String>,
    payment_initiator: PaymentInitiator,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaymentInitiator {
    Customer,
    Merchant,
}

impl From<Option<bool>> for PaymentInitiator {
    fn from(off_session: Option<bool>) -> Self {
        match off_session {
            Some(true) => Self::Merchant,
            Some(false) | None => Self::Customer,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalVaultRequest {
    vault_id: Secret<String>,
    payment_initiator: PaymentInitiator,
    #[serde(skip_serializing_if = "Option::is_none")]
    attributes: Option<VaultRequestAttributes>,
}

impl BillingAgreementStruct {
    /// PayPal billing agreement ids are consistently `B-` prefixed, which is the only signal
    /// available here - the mandate id reaches the connector as an opaque string with no
    /// accompanying metadata describing which namespace it belongs to.
    const ID_PREFIX: &'static str = "B-";

    fn is_billing_agreement_id(mandate_id: &str) -> bool {
        mandate_id.starts_with(Self::ID_PREFIX)
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum CardRequest {
    CardRequestStruct(CardRequestStruct),
    CardVaultStruct(VaultStruct),
}
#[derive(Debug, Serialize)]
pub struct CardRequestAttributes {
    vault: Option<PaypalVault>,
    verification: Option<ThreeDsMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    customer: Option<CustomerRequestData>,
}

#[derive(Debug, Serialize)]
pub struct ThreeDsMethod {
    method: ThreeDsType,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThreeDsType {
    ScaAlways,
}

#[derive(Debug, Serialize)]
pub struct RedirectRequest {
    name: Secret<String>,
    country_code: enums::CountryAlpha2,
    experience_context: ContextStruct,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ContextStruct {
    #[serde(skip_serializing_if = "Option::is_none")]
    return_url: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cancel_url: Option<Secret<String>>,
    user_action: Option<UserAction>,
    shipping_preference: ShippingPreference,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum UserAction {
    #[serde(rename = "PAY_NOW")]
    PayNow,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ShippingPreference {
    #[serde(rename = "SET_PROVIDED_ADDRESS")]
    SetProvidedAddress,
    #[serde(rename = "GET_FROM_FILE")]
    GetFromFile,
    #[serde(rename = "NO_SHIPPING")]
    NoShipping,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum PaypalRedirectionRequest {
    PaypalRedirectionStruct(PaypalRedirectionStruct),
    PaypalVaultStruct(PaypalVaultRequest),
    BillingAgreementStruct(BillingAgreementStruct),
}

impl PaypalRedirectionRequest {
    fn from_mandate_id(
        source_payment_instrument_id: String,
        attributes: Option<VaultRequestAttributes>,
        off_session: Option<bool>,
    ) -> Self {
        let payment_initiator = PaymentInitiator::from(off_session);
        if BillingAgreementStruct::is_billing_agreement_id(&source_payment_instrument_id) {
            Self::BillingAgreementStruct(BillingAgreementStruct {
                billing_agreement_id: source_payment_instrument_id.into(),
                payment_initiator,
            })
        } else {
            Self::PaypalVaultStruct(PaypalVaultRequest {
                vault_id: source_payment_instrument_id.into(),
                payment_initiator,
                attributes,
            })
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalRedirectionStruct {
    experience_context: ContextStruct,
    attributes: Option<Attributes>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Attributes {
    vault: PaypalVault,
    #[serde(skip_serializing_if = "Option::is_none")]
    customer: Option<CustomerRequestData>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaypalRedirectionResponse {
    attributes: Option<AttributeResponse>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EpsRedirectionResponse {
    name: Option<Secret<String>>,
    country_code: Option<enums::CountryAlpha2>,
    bic: Option<Secret<String>>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct IdealRedirectionResponse {
    name: Option<Secret<String>>,
    country_code: Option<enums::CountryAlpha2>,
    bic: Option<Secret<String>>,
    iban_last_chars: Option<Secret<String>>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AttributeResponse {
    vault: PaypalVaultResponse,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaypalVault {
    store_in_vault: StoreInVault,
    usage_type: UsageType,
    // required for vaulting multiple payment tokens for a customer, as per Paypal's documentation. If false or not provided, only one payment token can be vaulted for a customer. If true, multiple payment tokens can be vaulted for a customer. and this will be required for returning customer flow.
    permit_multiple_payment_tokens: Option<bool>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PaypalVaultResponse {
    id: Option<String>,
    status: String,
    customer: Option<CustomerId>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CustomerId {
    id: String,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StoreInVault {
    OnSuccess,
    #[serde(other)]
    Unknown,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsageType {
    Merchant,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentSourceItem {
    Card(CardRequest),
    Paypal(PaypalRedirectionRequest),
    IDeal(RedirectRequest),
    Eps(RedirectRequest),
    Giropay(RedirectRequest),
    Sofort(RedirectRequest),
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CardVaultResponse {
    attributes: Option<AttributeResponse>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "lowercase")]
pub enum PaymentSourceItemResponse {
    Card(CardVaultResponse),
    Paypal(PaypalRedirectionResponse),
    Eps(EpsRedirectionResponse),
    Ideal(IdealRedirectionResponse),
}

#[derive(Debug, Serialize)]
pub struct PaypalPaymentsRequest {
    intent: PaypalPaymentIntent,
    purchase_units: Vec<PurchaseUnitRequest>,
    payment_source: Option<PaymentSourceItem>,
}

#[derive(Debug, Serialize)]
pub struct PaypalZeroMandateRequest {
    payment_source: ZeroMandateSourceItem,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ZeroMandateSourceItem {
    Card(CardMandateRequest),
    Paypal(PaypalMandateStruct),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalMandateStruct {
    experience_context: Option<ContextStruct>,
    usage_type: UsageType,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CardMandateRequest {
    billing_address: Option<Address>,
    expiry: Option<Secret<String>>,
    name: Option<Secret<String>>,
    number: Option<cards::CardNumber>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalSetupMandatesResponse {
    id: String,
    customer: Customer,
    payment_source: ZeroMandateSourceItem,
    links: Vec<PaypalLinks>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Customer {
    id: String,
}

impl<F, T> TryFrom<ResponseRouterData<F, PaypalSetupMandatesResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, PaypalSetupMandatesResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let info_response = item.response;

        let mandate_reference = Some(MandateReference {
            connector_mandate_id: Some(info_response.id.clone()),
            payment_method_id: None,
            mandate_metadata: None,
            connector_mandate_request_reference_id: None,
        });
        // https://developer.paypal.com/docs/api/payment-tokens/v3/#payment-tokens_create
        // If 201 status code, then order is captured, other status codes are handled by the error handler
        let status = if item.http_code == 201 {
            enums::AttemptStatus::Charged
        } else {
            enums::AttemptStatus::Failure
        };
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(info_response.id.clone()),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(mandate_reference),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: Some(info_response.id.clone()),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..item.data
        })
    }
}
impl TryFrom<&SetupMandateRouterData> for PaypalZeroMandateRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &SetupMandateRouterData) -> Result<Self, Self::Error> {
        if item.request.amount > 0 {
            return Err(errors::ConnectorError::FlowNotSupported {
                flow: "Setup Mandate with non zero amount".to_string(),
                connector: "Paypal".to_string(),
            }
            .into());
        }
        let payment_source = match item.request.payment_method_data.clone() {
            PaymentMethodData::Card(ccard) => ZeroMandateSourceItem::Card(CardMandateRequest {
                billing_address: get_address_info(item.get_optional_billing()),
                expiry: Some(ccard.get_expiry_date_as_yyyymm("-")),
                name: item.get_optional_billing_full_name(),
                number: Some(ccard.card_number),
            }),

            PaymentMethodData::Wallet(_)
            | PaymentMethodData::CardRedirect(_)
            | PaymentMethodData::PayLater(_)
            | PaymentMethodData::BankRedirect(_)
            | PaymentMethodData::BankDebit(_)
            | PaymentMethodData::BankTransfer(_)
            | PaymentMethodData::Crypto(_)
            | PaymentMethodData::MandatePayment
            | PaymentMethodData::Reward
            | PaymentMethodData::RealTimePayment(_)
            | PaymentMethodData::Upi(_)
            | PaymentMethodData::Voucher(_)
            | PaymentMethodData::GiftCard(_)
            | PaymentMethodData::CardToken(_)
            | PaymentMethodData::CardDetailsForNetworkTransactionId(_)
            | PaymentMethodData::DecryptedWalletTokenDetailsForNetworkTransactionId(_)
            | PaymentMethodData::NetworkTokenDetailsForNetworkTransactionId(_)
            | PaymentMethodData::CardWithOptionalCVC(_)
            | PaymentMethodData::CardWithNetworkTokenDetails(_)
            | PaymentMethodData::CardWithLimitedDetails(_)
            | PaymentMethodData::NetworkToken(_)
            | PaymentMethodData::OpenBanking(_)
            | PaymentMethodData::MobilePayment(_) => Err(errors::ConnectorError::NotImplemented(
                utils::get_unimplemented_payment_method_error_message("Paypal"),
            ))?,
        };

        Ok(Self { payment_source })
    }
}

fn get_address_info(
    payment_address: Option<&hyperswitch_domain_models::address::Address>,
) -> Option<Address> {
    let address = payment_address.and_then(|payment_address| payment_address.address.as_ref());
    match address {
        Some(address) => address.get_optional_country().map(|country| Address {
            country_code: country.to_owned(),
            address_line_1: address.line1.clone(),
            postal_code: address.zip.clone(),
            admin_area_2: address.city.clone(),
        }),
        None => None,
    }
}
fn get_payment_source(
    item: &PaymentsAuthorizeRouterData,
    bank_redirection_data: &BankRedirectData,
) -> Result<PaymentSourceItem, error_stack::Report<errors::ConnectorError>> {
    match bank_redirection_data {
        BankRedirectData::Eps { .. } => Ok(PaymentSourceItem::Eps(RedirectRequest {
            name: item.get_billing_full_name()?,
            country_code: item.get_billing_country()?,
            experience_context: ContextStruct {
                return_url: item.request.complete_authorize_url.clone(),
                cancel_url: item.request.complete_authorize_url.clone(),
                shipping_preference: if item.get_optional_shipping_country().is_some() {
                    ShippingPreference::SetProvidedAddress
                } else {
                    ShippingPreference::GetFromFile
                },
                user_action: Some(UserAction::PayNow),
            },
        })),
        BankRedirectData::Giropay { .. } => Ok(PaymentSourceItem::Giropay(RedirectRequest {
            name: item.get_billing_full_name()?,
            country_code: item.get_billing_country()?,
            experience_context: ContextStruct {
                return_url: item.request.complete_authorize_url.clone(),
                cancel_url: item.request.complete_authorize_url.clone(),
                shipping_preference: if item.get_optional_shipping_country().is_some() {
                    ShippingPreference::SetProvidedAddress
                } else {
                    ShippingPreference::GetFromFile
                },
                user_action: Some(UserAction::PayNow),
            },
        })),
        BankRedirectData::Ideal { .. } => Ok(PaymentSourceItem::IDeal(RedirectRequest {
            name: item.get_billing_full_name()?,
            country_code: item.get_billing_country()?,
            experience_context: ContextStruct {
                return_url: item.request.complete_authorize_url.clone(),
                cancel_url: item.request.complete_authorize_url.clone(),
                shipping_preference: if item.get_optional_shipping_country().is_some() {
                    ShippingPreference::SetProvidedAddress
                } else {
                    ShippingPreference::GetFromFile
                },
                user_action: Some(UserAction::PayNow),
            },
        })),
        BankRedirectData::Sofort { .. } => Ok(PaymentSourceItem::Sofort(RedirectRequest {
            name: item.get_billing_full_name()?,
            country_code: item.get_billing_country()?,
            experience_context: ContextStruct {
                return_url: item.request.complete_authorize_url.clone(),
                cancel_url: item.request.complete_authorize_url.clone(),
                shipping_preference: if item.get_optional_shipping_country().is_some() {
                    ShippingPreference::SetProvidedAddress
                } else {
                    ShippingPreference::GetFromFile
                },
                user_action: Some(UserAction::PayNow),
            },
        })),
        BankRedirectData::BancontactCard { .. }
        | BankRedirectData::Blik { .. }
        | BankRedirectData::Przelewy24 { .. } => Err(errors::ConnectorError::NotImplemented(
            utils::get_unimplemented_payment_method_error_message("Paypal"),
        )
        .into()),
        BankRedirectData::Bizum {}
        | BankRedirectData::Eft { .. }
        | BankRedirectData::Interac { .. }
        | BankRedirectData::OnlineBankingCzechRepublic { .. }
        | BankRedirectData::OnlineBankingFinland { .. }
        | BankRedirectData::OnlineBankingPoland { .. }
        | BankRedirectData::OnlineBankingSlovakia { .. }
        | BankRedirectData::OpenBankingUk { .. }
        | BankRedirectData::Trustly { .. }
        | BankRedirectData::OnlineBankingFpx { .. }
        | BankRedirectData::OnlineBankingThailand { .. }
        | BankRedirectData::LocalBankRedirect {}
        | BankRedirectData::OpenBanking { .. } => Err(errors::ConnectorError::NotImplemented(
            utils::get_unimplemented_payment_method_error_message("Paypal"),
        ))?,
    }
}

fn get_payee(auth_type: &PaypalAuthType) -> Option<Payee> {
    auth_type
        .get_credentials()
        .ok()
        .and_then(|credentials| credentials.get_payer_id())
        .map(|payer_id| Payee {
            merchant_id: payer_id,
        })
}

impl TryFrom<&PaypalRouterData<&PaymentsPostSessionTokensRouterData>> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PaymentsPostSessionTokensRouterData>,
    ) -> Result<Self, Self::Error> {
        let intent = if item.router_data.request.is_auto_capture()? {
            PaypalPaymentIntent::Capture
        } else {
            PaypalPaymentIntent::Authorize
        };
        let paypal_auth: PaypalAuthType =
            PaypalAuthType::try_from(&item.router_data.connector_auth_type)?;
        let payee = get_payee(&paypal_auth);

        let amount = OrderRequestAmount::try_from(item)?;
        let connector_request_reference_id =
            item.router_data.connector_request_reference_id.clone();

        let shipping_address = ShippingAddress::from(item);
        let has_shipping_address = item.router_data.get_optional_shipping_country().is_some();
        let item_details = vec![ItemDetails::try_from(item)?];

        let purchase_units = vec![PurchaseUnitRequest {
            reference_id: Some(connector_request_reference_id.clone()),
            custom_id: item.router_data.request.merchant_order_reference_id.clone(),
            invoice_id: Some(connector_request_reference_id),
            amount,
            payee,
            shipping: has_shipping_address.then_some(shipping_address),
            items: item_details,
            description: item
                .router_data
                .request
                .description
                .as_deref()
                .map(str::trim)
                .filter(|description| !description.is_empty())
                .map(truncate_to_paypal_limit),
        }];
        let payment_source = Some(PaymentSourceItem::Paypal(
            PaypalRedirectionRequest::PaypalRedirectionStruct(PaypalRedirectionStruct {
                experience_context: ContextStruct {
                    // The order is approved in the JS SDK popup, which hands control back to the
                    // Smart Button (onApprove). With a return_url PayPal treats it as a redirect
                    // flow and navigates the popup there instead, so onApprove never runs.
                    return_url: None,
                    cancel_url: None,
                    shipping_preference: get_shipping_preference(has_shipping_address),
                    user_action: Some(UserAction::PayNow),
                },
                attributes: match item.router_data.request.setup_future_usage {
                    Some(setup_future_usage) => match setup_future_usage {
                        enums::FutureUsage::OffSession => Some(Attributes {
                            vault: PaypalVault {
                                store_in_vault: StoreInVault::OnSuccess,
                                usage_type: UsageType::Merchant,
                                permit_multiple_payment_tokens: Some(true),
                            },
                            customer: None,
                        }),
                        enums::FutureUsage::OnSession => None,
                    },
                    None => None,
                },
            }),
        ));

        Ok(Self {
            intent,
            purchase_units,
            payment_source,
        })
    }
}

impl TryFrom<&PaypalRouterData<&SdkSessionUpdateRouterData>> for PaypalUpdateOrderRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &PaypalRouterData<&SdkSessionUpdateRouterData>) -> Result<Self, Self::Error> {
        let op = PaypalOperationType::Replace;

        // Create separate paths for amount and items
        let reference_id = &item.router_data.connector_request_reference_id;

        let amount_path = format!("/purchase_units/@reference_id=='{reference_id}'/amount");
        let items_path = format!("/purchase_units/@reference_id=='{reference_id}'/items");

        let amount_value = Value::Amount(OrderRequestAmount::try_from(item)?);

        let items_value = Value::Items(vec![ItemDetails::try_from(item)?]);

        Ok(Self(vec![
            Operation {
                op: op.clone(),
                path: amount_path,
                value: amount_value,
            },
            Operation {
                op,
                path: items_path,
                value: items_value,
            },
        ]))
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalExtendAuthorizationRequest {
    amount: OrderAmount,
}

impl TryFrom<&PaypalRouterData<&PaymentsExtendAuthorizationRouterData>>
    for PaypalExtendAuthorizationRequest
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PaymentsExtendAuthorizationRouterData>,
    ) -> Result<Self, Self::Error> {
        let amount = OrderAmount {
            currency_code: item.router_data.request.currency,
            value: item.amount.clone(),
        };
        Ok(Self { amount })
    }
}

impl TryFrom<&PaypalRouterData<&PaymentsAuthorizeRouterData>> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let paypal_auth: PaypalAuthType =
            PaypalAuthType::try_from(&item.router_data.connector_auth_type)?;
        let payee = get_payee(&paypal_auth);

        let amount = OrderRequestAmount::from(item);

        let intent = if item.router_data.request.is_auto_capture()? {
            PaypalPaymentIntent::Capture
        } else {
            PaypalPaymentIntent::Authorize
        };

        let connector_request_reference_id =
            item.router_data.connector_request_reference_id.clone();

        let shipping_address = ShippingAddress::from(item);
        let item_details = vec![ItemDetails::from(item)];

        let purchase_units = vec![PurchaseUnitRequest {
            reference_id: Some(connector_request_reference_id.clone()),
            custom_id: item.router_data.request.merchant_order_reference_id.clone(),
            invoice_id: Some(connector_request_reference_id),
            amount,
            payee,
            shipping: Some(shipping_address),
            items: item_details,
            description: None,
        }];

        match item.router_data.request.payment_method_data {
            PaymentMethodData::Card(ref ccard) => {
                let card = item.router_data.request.get_card()?;
                let expiry = Some(card.get_expiry_date_as_yyyymm("-"));

                let verification = match item.router_data.auth_type {
                    enums::AuthenticationType::ThreeDs => Some(ThreeDsMethod {
                        method: ThreeDsType::ScaAlways,
                    }),
                    enums::AuthenticationType::NoThreeDs => None,
                };

                let payment_source = Some(PaymentSourceItem::Card(CardRequest::CardRequestStruct(
                    CardRequestStruct {
                        billing_address: get_address_info(item.router_data.get_optional_billing()),
                        expiry,
                        name: item.router_data.get_optional_billing_full_name(),
                        number: Some(ccard.card_number.clone()),
                        security_code: Some(ccard.card_cvc.clone()),
                        attributes: Some(CardRequestAttributes {
                            vault: match item.router_data.request.setup_future_usage {
                                Some(setup_future_usage) => match setup_future_usage {
                                    enums::FutureUsage::OffSession => Some(PaypalVault {
                                        store_in_vault: StoreInVault::OnSuccess,
                                        usage_type: UsageType::Merchant,
                                        // only required for paypal
                                        permit_multiple_payment_tokens: Some(false),
                                    }),

                                    enums::FutureUsage::OnSession => None,
                                },
                                None => None,
                            },
                            customer: item.router_data.get_optional_customer_id().as_ref().map(
                                |customer_id| CustomerRequestData {
                                    merchant_customer_id: Some(customer_id.clone()),
                                },
                            ),
                            verification,
                        }),
                    },
                )));

                Ok(Self {
                    intent,
                    purchase_units,
                    payment_source,
                })
            }
            PaymentMethodData::Wallet(ref wallet_data) => match wallet_data {
                WalletData::PaypalRedirect(_) => {
                    let payment_source = Some(PaymentSourceItem::Paypal(
                        PaypalRedirectionRequest::PaypalRedirectionStruct(
                            PaypalRedirectionStruct {
                                experience_context: ContextStruct {
                                    return_url: item
                                        .router_data
                                        .request
                                        .complete_authorize_url
                                        .clone(),
                                    cancel_url: item
                                        .router_data
                                        .request
                                        .complete_authorize_url
                                        .clone(),
                                    shipping_preference: if item
                                        .router_data
                                        .get_optional_shipping()
                                        .is_some()
                                    {
                                        ShippingPreference::SetProvidedAddress
                                    } else {
                                        ShippingPreference::GetFromFile
                                    },
                                    user_action: Some(UserAction::PayNow),
                                },
                                attributes: match item.router_data.request.setup_future_usage {
                                    Some(setup_future_usage) => match setup_future_usage {
                                        enums::FutureUsage::OffSession => Some(Attributes {
                                            vault: PaypalVault {
                                                store_in_vault: StoreInVault::OnSuccess,
                                                usage_type: UsageType::Merchant,
                                                permit_multiple_payment_tokens: Some(true),
                                            },
                                            customer: item
                                                .router_data
                                                .get_optional_customer_id()
                                                .as_ref()
                                                .map(|customer_id| CustomerRequestData {
                                                    merchant_customer_id: Some(
                                                        customer_id.to_owned(),
                                                    ),
                                                }),
                                        }),
                                        enums::FutureUsage::OnSession => None,
                                    },
                                    None => None,
                                },
                            },
                        ),
                    ));

                    Ok(Self {
                        intent,
                        purchase_units,
                        payment_source,
                    })
                }
                WalletData::PaypalSdk(_) => {
                    let payment_source = Some(PaymentSourceItem::Paypal(
                        PaypalRedirectionRequest::PaypalRedirectionStruct(
                            PaypalRedirectionStruct {
                                experience_context: ContextStruct {
                                    return_url: None,
                                    cancel_url: None,
                                    shipping_preference: ShippingPreference::GetFromFile,
                                    user_action: Some(UserAction::PayNow),
                                },
                                attributes: match item.router_data.request.setup_future_usage {
                                    Some(setup_future_usage) => match setup_future_usage {
                                        enums::FutureUsage::OffSession => Some(Attributes {
                                            vault: PaypalVault {
                                                store_in_vault: StoreInVault::OnSuccess,
                                                usage_type: UsageType::Merchant,
                                                permit_multiple_payment_tokens: Some(true),
                                            },
                                            customer: item
                                                .router_data
                                                .get_optional_customer_id()
                                                .as_ref()
                                                .map(|customer_id| CustomerRequestData {
                                                    merchant_customer_id: Some(
                                                        customer_id.to_owned(),
                                                    ),
                                                }),
                                        }),
                                        enums::FutureUsage::OnSession => None,
                                    },
                                    None => None,
                                },
                            },
                        ),
                    ));

                    Ok(Self {
                        intent,
                        purchase_units,
                        payment_source,
                    })
                }
                WalletData::AliPayQr(_)
                | WalletData::AliPayRedirect(_)
                | WalletData::AliPayHkRedirect(_)
                | WalletData::AmazonPayRedirect(_)
                | WalletData::Paysera(_)
                | WalletData::Skrill(_)
                | WalletData::Neteller(_)
                | WalletData::MomoRedirect(_)
                | WalletData::KakaoPayRedirect(_)
                | WalletData::GoPayRedirect(_)
                | WalletData::GcashRedirect(_)
                | WalletData::AmazonPay(_)
                | WalletData::ApplePay(_)
                | WalletData::ApplePayRedirect(_)
                | WalletData::ApplePayThirdPartySdk(_)
                | WalletData::DanaRedirect {}
                | WalletData::GooglePay(_)
                | WalletData::BluecodeRedirect {}
                | WalletData::GooglePayRedirect(_)
                | WalletData::GooglePayThirdPartySdk(_)
                | WalletData::MbWayRedirect(_)
                | WalletData::MobilePayRedirect(_)
                | WalletData::SamsungPay(_)
                | WalletData::TwintRedirect {}
                | WalletData::VippsRedirect {}
                | WalletData::WeroRedirect {}
                | WalletData::TouchNGoRedirect(_)
                | WalletData::WeChatPayRedirect(_)
                | WalletData::WeChatPayQr(_)
                | WalletData::CashappQr(_)
                | WalletData::SwishQr(_)
                | WalletData::Mifinity(_)
                | WalletData::RevolutPay(_)
                | WalletData::Paze(_)
                | WalletData::MercadoPagoSdk(_)
                | WalletData::WompiCheckout {}
                | WalletData::StripeCheckout {}
                | WalletData::IzipayCheckout {}
                | WalletData::MercadoPagoCheckoutPro {}
                | WalletData::MercadoPagoQr {}
                | WalletData::NaveCheckout {}
                | WalletData::NaveQr {}
                | WalletData::NavePoint {}
                | WalletData::MercadoPagoPoint {} => Err(errors::ConnectorError::NotImplemented(
                    utils::get_unimplemented_payment_method_error_message("Paypal"),
                ))?,
            },
            PaymentMethodData::BankRedirect(ref bank_redirection_data) => {
                let bank_redirect_intent = if item.router_data.request.is_auto_capture()? {
                    PaypalPaymentIntent::Capture
                } else {
                    Err(errors::ConnectorError::FlowNotSupported {
                        flow: "Manual capture method for Bank Redirect".to_string(),
                        connector: "Paypal".to_string(),
                    })?
                };

                let payment_source =
                    Some(get_payment_source(item.router_data, bank_redirection_data)?);

                Ok(Self {
                    intent: bank_redirect_intent,
                    purchase_units,
                    payment_source,
                })
            }
            PaymentMethodData::CardRedirect(ref card_redirect_data) => {
                Self::try_from(card_redirect_data)
            }
            PaymentMethodData::PayLater(ref paylater_data) => Self::try_from(paylater_data),
            PaymentMethodData::BankDebit(ref bank_debit_data) => Self::try_from(bank_debit_data),
            PaymentMethodData::BankTransfer(ref bank_transfer_data) => {
                Self::try_from(bank_transfer_data.as_ref())
            }
            PaymentMethodData::Voucher(ref voucher_data) => Self::try_from(voucher_data),
            PaymentMethodData::GiftCard(ref giftcard_data) => {
                Self::try_from(giftcard_data.as_ref())
            }
            PaymentMethodData::MandatePayment => {
                let payment_method_type = item
                    .router_data
                    .get_recurring_mandate_payment_data()?
                    .payment_method_type
                    .ok_or_else(missing_field_err("payment_method_type"))?;

                let connector_mandate_id = item.router_data.request.connector_mandate_id().ok_or(
                    errors::ConnectorError::MissingRequiredField {
                        field_name: "connector_mandate_id".into(),
                    },
                )?;

                let payment_source = match payment_method_type {
                    #[cfg(feature = "v1")]
                    enums::PaymentMethodType::Credit | enums::PaymentMethodType::Debit => Ok(Some(
                        PaymentSourceItem::Card(CardRequest::CardVaultStruct(VaultStruct {
                            vault_id: connector_mandate_id.into(),
                            attributes: item.router_data.get_optional_customer_id().as_ref().map(
                                |customer_id| VaultRequestAttributes {
                                    customer: Some(CustomerRequestData {
                                        merchant_customer_id: Some(customer_id.clone()),
                                    }),
                                },
                            ),
                        })),
                    )),
                    #[cfg(feature = "v2")]
                    enums::PaymentMethodType::Credit
                    | enums::PaymentMethodType::Debit
                    | enums::PaymentMethodType::Card => Ok(Some(PaymentSourceItem::Card(
                        CardRequest::CardVaultStruct(VaultStruct {
                            vault_id: connector_mandate_id.into(),
                            attributes: item.router_data.request.customer_id.as_ref().map(
                                |customer_id| VaultRequestAttributes {
                                    customer: Some(CustomerRequestData {
                                        merchant_customer_id: Some(customer_id.clone()),
                                    }),
                                },
                            ),
                        }),
                    ))),
                    enums::PaymentMethodType::Paypal => Ok(Some(PaymentSourceItem::Paypal(
                        PaypalRedirectionRequest::from_mandate_id(
                            connector_mandate_id,
                            item.router_data.get_optional_customer_id().as_ref().map(
                                |customer_id| VaultRequestAttributes {
                                    customer: Some(CustomerRequestData {
                                        merchant_customer_id: Some(customer_id.clone()),
                                    }),
                                },
                            ),
                            item.router_data.request.off_session,
                        ),
                    ))),
                    enums::PaymentMethodType::Ach
                    | enums::PaymentMethodType::Affirm
                    | enums::PaymentMethodType::AfterpayClearpay
                    | enums::PaymentMethodType::Alfamart
                    | enums::PaymentMethodType::AliPay
                    | enums::PaymentMethodType::AliPayHk
                    | enums::PaymentMethodType::Alma
                    | enums::PaymentMethodType::AmazonPay
                    | enums::PaymentMethodType::Paysera
                    | enums::PaymentMethodType::Skrill
                    | enums::PaymentMethodType::Neteller
                    | enums::PaymentMethodType::ApplePay
                    | enums::PaymentMethodType::Atome
                    | enums::PaymentMethodType::Bacs
                    | enums::PaymentMethodType::BancontactCard
                    | enums::PaymentMethodType::Becs
                    | enums::PaymentMethodType::Benefit
                    | enums::PaymentMethodType::Bizum
                    | enums::PaymentMethodType::BhnCardNetwork
                    | enums::PaymentMethodType::Blik
                    | enums::PaymentMethodType::Boleto
                    | enums::PaymentMethodType::BcaBankTransfer
                    | enums::PaymentMethodType::BniVa
                    | enums::PaymentMethodType::BriVa
                    | enums::PaymentMethodType::CardRedirect
                    | enums::PaymentMethodType::CimbVa
                    | enums::PaymentMethodType::ClassicReward
                    | enums::PaymentMethodType::CryptoCurrency
                    | enums::PaymentMethodType::Cashapp
                    | enums::PaymentMethodType::Dana
                    | enums::PaymentMethodType::DanamonVa
                    | enums::PaymentMethodType::DirectCarrierBilling
                    | enums::PaymentMethodType::DuitNow
                    | enums::PaymentMethodType::Efecty
                    | enums::PaymentMethodType::Eft
                    | enums::PaymentMethodType::EftDebitOrder
                    | enums::PaymentMethodType::Eps
                    | enums::PaymentMethodType::Bluecode
                    | enums::PaymentMethodType::Fps
                    | enums::PaymentMethodType::Evoucher
                    | enums::PaymentMethodType::Giropay
                    | enums::PaymentMethodType::Givex
                    | enums::PaymentMethodType::GooglePay
                    | enums::PaymentMethodType::GoPay
                    | enums::PaymentMethodType::Gcash
                    | enums::PaymentMethodType::Ideal
                    | enums::PaymentMethodType::Interac
                    | enums::PaymentMethodType::Indomaret
                    | enums::PaymentMethodType::Klarna
                    | enums::PaymentMethodType::KakaoPay
                    | enums::PaymentMethodType::LocalBankRedirect
                    | enums::PaymentMethodType::MandiriVa
                    | enums::PaymentMethodType::Knet
                    | enums::PaymentMethodType::MbWay
                    | enums::PaymentMethodType::MobilePay
                    | enums::PaymentMethodType::Momo
                    | enums::PaymentMethodType::MomoAtm
                    | enums::PaymentMethodType::Multibanco
                    | enums::PaymentMethodType::OnlineBankingThailand
                    | enums::PaymentMethodType::OnlineBankingCzechRepublic
                    | enums::PaymentMethodType::OnlineBankingFinland
                    | enums::PaymentMethodType::OnlineBankingFpx
                    | enums::PaymentMethodType::OnlineBankingPoland
                    | enums::PaymentMethodType::OnlineBankingSlovakia
                    | enums::PaymentMethodType::OpenBankingPIS
                    | enums::PaymentMethodType::Oxxo
                    | enums::PaymentMethodType::PagoEfectivo
                    | enums::PaymentMethodType::PermataBankTransfer
                    | enums::PaymentMethodType::OpenBankingUk
                    | enums::PaymentMethodType::PayBright
                    | enums::PaymentMethodType::Pix
                    | enums::PaymentMethodType::PixKey
                    | enums::PaymentMethodType::PixEmv
                    | enums::PaymentMethodType::PixQr
                    | enums::PaymentMethodType::PixAutomaticoPush
                    | enums::PaymentMethodType::PixAutomaticoQr
                    | enums::PaymentMethodType::Payshap
                    | enums::PaymentMethodType::PayshapProxy
                    | enums::PaymentMethodType::PaySafeCard
                    | enums::PaymentMethodType::Przelewy24
                    | enums::PaymentMethodType::PromptPay
                    | enums::PaymentMethodType::Pse
                    | enums::PaymentMethodType::Qris
                    | enums::PaymentMethodType::RedCompra
                    | enums::PaymentMethodType::RedPagos
                    | enums::PaymentMethodType::SamsungPay
                    | enums::PaymentMethodType::Sepa
                    | enums::PaymentMethodType::SepaGuarenteedDebit
                    | enums::PaymentMethodType::SepaBankTransfer
                    | enums::PaymentMethodType::Sofort
                    | enums::PaymentMethodType::Swish
                    | enums::PaymentMethodType::TouchNGo
                    | enums::PaymentMethodType::Trustly
                    | enums::PaymentMethodType::Twint
                    | enums::PaymentMethodType::UpiCollect
                    | enums::PaymentMethodType::UpiIntent
                    | enums::PaymentMethodType::Vipps
                    | enums::PaymentMethodType::Wero
                    | enums::PaymentMethodType::VietQr
                    | enums::PaymentMethodType::Venmo
                    | enums::PaymentMethodType::Walley
                    | enums::PaymentMethodType::WeChatPay
                    | enums::PaymentMethodType::SevenEleven
                    | enums::PaymentMethodType::Lawson
                    | enums::PaymentMethodType::MiniStop
                    | enums::PaymentMethodType::FamilyMart
                    | enums::PaymentMethodType::Seicomart
                    | enums::PaymentMethodType::PayEasy
                    | enums::PaymentMethodType::LocalBankTransfer
                    | enums::PaymentMethodType::InstantBankTransfer
                    | enums::PaymentMethodType::InstantBankTransferFinland
                    | enums::PaymentMethodType::InstantBankTransferPoland
                    | enums::PaymentMethodType::Mifinity
                    | enums::PaymentMethodType::Paze
                    | enums::PaymentMethodType::IndonesianBankTransfer
                    | enums::PaymentMethodType::Flexiti
                    | enums::PaymentMethodType::RevolutPay
                    | enums::PaymentMethodType::Breadpay
                    | enums::PaymentMethodType::UpiQr
                    | enums::PaymentMethodType::Payjustnow
                    | enums::PaymentMethodType::OpenBanking
                    | enums::PaymentMethodType::NetworkToken
                    | enums::PaymentMethodType::MercadoPago
                    | enums::PaymentMethodType::Wompi
                    | enums::PaymentMethodType::StripeCheckout
                    | enums::PaymentMethodType::Izipay
                    | enums::PaymentMethodType::Nave
                    | enums::PaymentMethodType::Ted => Err(errors::ConnectorError::NotImplemented(
                        utils::get_unimplemented_payment_method_error_message("paypal"),
                    )),
                };

                Ok(Self {
                    intent,
                    purchase_units,
                    payment_source: payment_source?,
                })
            }
            PaymentMethodData::Reward
            | PaymentMethodData::RealTimePayment(_)
            | PaymentMethodData::MobilePayment(_)
            | PaymentMethodData::Crypto(_)
            | PaymentMethodData::Upi(_)
            | PaymentMethodData::OpenBanking(_)
            | PaymentMethodData::CardToken(_)
            | PaymentMethodData::NetworkToken(_)
            | PaymentMethodData::CardDetailsForNetworkTransactionId(_)
            | PaymentMethodData::CardWithOptionalCVC(_)
            | PaymentMethodData::CardWithNetworkTokenDetails(_)
            | PaymentMethodData::CardWithLimitedDetails(_)
            | PaymentMethodData::DecryptedWalletTokenDetailsForNetworkTransactionId(_)
            | PaymentMethodData::NetworkTokenDetailsForNetworkTransactionId(_) => {
                Err(errors::ConnectorError::NotImplemented(
                    utils::get_unimplemented_payment_method_error_message("Paypal"),
                )
                .into())
            }
        }
    }
}

impl TryFrom<&CardRedirectData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &CardRedirectData) -> Result<Self, Self::Error> {
        match value {
            CardRedirectData::Knet {}
            | CardRedirectData::Benefit {}
            | CardRedirectData::MomoAtm {}
            | CardRedirectData::CardRedirect {} => Err(errors::ConnectorError::NotImplemented(
                utils::get_unimplemented_payment_method_error_message("Paypal"),
            )
            .into()),
        }
    }
}

impl TryFrom<&PayLaterData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &PayLaterData) -> Result<Self, Self::Error> {
        match value {
            PayLaterData::KlarnaRedirect { .. }
            | PayLaterData::KlarnaSdk { .. }
            | PayLaterData::AffirmRedirect {}
            | PayLaterData::AfterpayClearpayRedirect { .. }
            | PayLaterData::PayBrightRedirect {}
            | PayLaterData::WalleyRedirect {}
            | PayLaterData::FlexitiRedirect {}
            | PayLaterData::AlmaRedirect {}
            | PayLaterData::AtomeRedirect {}
            | PayLaterData::BreadpayRedirect {}
            | PayLaterData::PayjustnowRedirect {} => Err(errors::ConnectorError::NotImplemented(
                utils::get_unimplemented_payment_method_error_message("Paypal"),
            )
            .into()),
        }
    }
}

impl TryFrom<&BankDebitData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &BankDebitData) -> Result<Self, Self::Error> {
        match value {
            BankDebitData::AchBankDebit { .. }
            | BankDebitData::SepaBankDebit { .. }
            | BankDebitData::BecsBankDebit { .. }
            | BankDebitData::BacsBankDebit { .. }
            | BankDebitData::EftDebitOrder { .. }
            | BankDebitData::SepaGuarenteedBankDebit { .. } => {
                Err(errors::ConnectorError::NotImplemented(
                    utils::get_unimplemented_payment_method_error_message("Paypal"),
                )
                .into())
            }
        }
    }
}

impl TryFrom<&BankTransferData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &BankTransferData) -> Result<Self, Self::Error> {
        match value {
            BankTransferData::AchBankTransfer { .. }
            | BankTransferData::SepaBankTransfer { .. }
            | BankTransferData::BacsBankTransfer { .. }
            | BankTransferData::MultibancoBankTransfer { .. }
            | BankTransferData::PermataBankTransfer { .. }
            | BankTransferData::BcaBankTransfer { .. }
            | BankTransferData::BniVaBankTransfer { .. }
            | BankTransferData::BriVaBankTransfer { .. }
            | BankTransferData::CimbVaBankTransfer { .. }
            | BankTransferData::DanamonVaBankTransfer { .. }
            | BankTransferData::MandiriVaBankTransfer { .. }
            | BankTransferData::Pix { .. }
            | BankTransferData::PixEmv {}
            | BankTransferData::PixQr {}
            | BankTransferData::PixAutomaticoPush { .. }
            | BankTransferData::PixAutomaticoQr {}
            | BankTransferData::Pse {}
            | BankTransferData::InstantBankTransfer {}
            | BankTransferData::InstantBankTransferFinland {}
            | BankTransferData::InstantBankTransferPoland {}
            | BankTransferData::IndonesianBankTransfer { .. }
            | BankTransferData::LocalBankTransfer { .. } => {
                Err(errors::ConnectorError::NotImplemented(
                    utils::get_unimplemented_payment_method_error_message("Paypal"),
                )
                .into())
            }
        }
    }
}

impl TryFrom<&VoucherData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &VoucherData) -> Result<Self, Self::Error> {
        match value {
            VoucherData::Boleto(_)
            | VoucherData::Efecty
            | VoucherData::PagoEfectivo
            | VoucherData::RedCompra
            | VoucherData::RedPagos
            | VoucherData::Alfamart(_)
            | VoucherData::Indomaret(_)
            | VoucherData::Oxxo
            | VoucherData::SevenEleven(_)
            | VoucherData::Lawson(_)
            | VoucherData::MiniStop(_)
            | VoucherData::FamilyMart(_)
            | VoucherData::Seicomart(_)
            | VoucherData::PayEasy(_) => Err(errors::ConnectorError::NotImplemented(
                utils::get_unimplemented_payment_method_error_message("Paypal"),
            )
            .into()),
        }
    }
}

impl TryFrom<&GiftCardData> for PaypalPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(value: &GiftCardData) -> Result<Self, Self::Error> {
        match value {
            GiftCardData::Givex(_)
            | GiftCardData::PaySafeCard {}
            | GiftCardData::BhnCardNetwork(_) => Err(errors::ConnectorError::NotImplemented(
                utils::get_unimplemented_payment_method_error_message("Paypal"),
            )
            .into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PaypalAuthUpdateRequest {
    grant_type: String,
    client_id: Secret<String>,
    client_secret: Secret<String>,
    response_type: Option<PaypalAuthResponseType>,
    target_customer_id: Option<Secret<String>>,
}
impl TryFrom<&RefreshTokenRouterData> for PaypalAuthUpdateRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &RefreshTokenRouterData) -> Result<Self, Self::Error> {
        Ok(Self {
            grant_type: "client_credentials".to_string(),
            client_id: item.get_request_id()?,
            client_secret: item.request.app_id.clone(),
            target_customer_id: None,
            response_type: None,
        })
    }
}

impl TryFrom<&PaymentsSessionRouterData> for PaypalAuthUpdateRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaymentsSessionRouterData) -> Result<Self, Self::Error> {
        let auth = PaypalAuthType::try_from(&item.connector_auth_type)?;
        let credentials = auth.get_credentials()?;

        let target_customer_id = match &item.feature_data {
            Some(FeatureData::PaypalReturningCustomer(customer)) => {
                customer.paypal_vault_customer_id.clone()
            }
            None => None,
        };

        Ok(Self {
            grant_type: "client_credentials".to_string(),
            client_id: credentials.get_client_id().clone(),
            client_secret: credentials.get_client_secret().clone(),
            response_type: Some(PaypalAuthResponseType::IdToken),
            target_customer_id,
        })
    }
}
impl
    ForeignTryFrom<(
        PaymentsSessionResponseRouterData<PaypalAuthUpdateResponse>,
        Self,
    )> for PaymentsSessionRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn foreign_try_from(
        (item, data): (
            PaymentsSessionResponseRouterData<PaypalAuthUpdateResponse>,
            Self,
        ),
    ) -> Result<Self, Self::Error> {
        let response = &item.response;
        let auth = PaypalAuthType::try_from(&data.connector_auth_type)?;
        let credentials = auth.get_credentials()?;
        let session_token = SessionToken::Paypal(Box::new(PaypalSessionTokenResponse {
            connector: "paypal".to_string(),
            session_token: credentials.get_client_id().clone().expose(),
            sdk_next_action: SdkNextAction {
                next_action: NextActionCall::PostSessionTokens,
                should_block_confirm: None,
            },
            client_token: None,
            data_user_id_token: response.id_token.clone().map(|id| id.expose()),
            transaction_info: None,
            currency: Some(data.request.currency),
            intent: data.request.capture_method.map(PaypalCaptureMethod::from),
        }));
        Ok(Self {
            response: Ok(PaymentsResponseData::SessionResponse { session_token }),
            ..data
        })
    }
}

#[derive(Default, Debug, Clone, Deserialize, PartialEq, Serialize)]
pub struct PaypalAuthUpdateResponse {
    pub access_token: Secret<String>,
    pub id_token: Option<Secret<String>>,
    pub token_type: String,
    pub expires_in: i64,
}
#[derive(Debug, Clone, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PaypalAuthResponseType {
    IdToken,
    #[serde(other)]
    Unknown,
}

impl<F, T> TryFrom<ResponseRouterData<F, PaypalAuthUpdateResponse, T, AccessToken>>
    for RouterData<F, T, AccessToken>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, PaypalAuthUpdateResponse, T, AccessToken>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(AccessToken {
                token: item.response.access_token,
                expires: item.response.expires_in,
            }),
            ..item.data
        })
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalIncrementalAuthRequest {
    amount: OrderAmount,
}

impl TryFrom<&PaypalRouterData<&PaymentsIncrementalAuthorizationRouterData>>
    for PaypalIncrementalAuthRequest
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &PaypalRouterData<&PaymentsIncrementalAuthorizationRouterData>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.amount.clone(),
            },
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct PaypalExtendedAuthResponse {
    status: PaypalExtendedAuthorizationStatus,
    status_details: Option<PaypalIncrementalAuthStatusDetails>,
    id: String,
    links: Vec<PaypalLinks>,
    #[serde(with = "common_utils::custom_serde::iso8601::option")]
    expiration_time: Option<PrimitiveDateTime>,
    #[serde(with = "common_utils::custom_serde::iso8601::option")]
    create_time: Option<PrimitiveDateTime>,
    #[serde(with = "common_utils::custom_serde::iso8601::option")]
    update_time: Option<PrimitiveDateTime>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalIncrementalAuthResponse {
    status: PaypalIncrementalStatus,
    status_details: Option<PaypalIncrementalAuthStatusDetails>,
    id: String,
    invoice_id: Option<String>,
    custom_id: Option<String>,
    links: Option<Vec<PaypalLinks>>,
    amount: Option<OrderAmount>,
    network_transaction_reference: Option<PaypalNetworkTransactionReference>,
    expiration_time: Option<String>,
    create_time: Option<String>,
    update_time: Option<String>,
    supplementary_data: Option<PaypalSupplementaryData>,
    payee: Option<Payee>,
    name: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalIncrementalStatus {
    CREATED,
    CAPTURED,
    DENIED,
    PARTIALLYCAPTURED,
    VOIDED,
    PENDING,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalExtendedAuthorizationStatus {
    Created,
    Captured,
    Denied,
    PartiallyCaptured,
    Voided,
    Pending,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalNetworkTransactionReference {
    id: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalIncrementalAuthStatusDetails {
    reason: Option<PaypalStatusPendingReason>,
}

#[derive(Debug, Deserialize, Serialize, strum::Display)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalStatusPendingReason {
    PENDINGREVIEW,
    DECLINEDBYRISKFRAUDFILTERS,
    #[serde(other)]
    Unknown,
}

fn get_incremental_authorization_status(
    item: PaypalIncrementalStatus,
    prev_status: common_enums::AuthorizationStatus,
) -> common_enums::AuthorizationStatus {
    match item {
        PaypalIncrementalStatus::CREATED
        | PaypalIncrementalStatus::CAPTURED
        | PaypalIncrementalStatus::PARTIALLYCAPTURED => common_enums::AuthorizationStatus::Success,
        PaypalIncrementalStatus::PENDING => common_enums::AuthorizationStatus::Processing,
        PaypalIncrementalStatus::DENIED | PaypalIncrementalStatus::VOIDED => {
            common_enums::AuthorizationStatus::Failure
        }
        PaypalIncrementalStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal incremental authorization status received; retaining previous status {:?}",
                prev_status
            );
            prev_status
        }
    }
}

fn get_extended_auth_attempt_status(
    item: PaypalExtendedAuthorizationStatus,
    prev_status: common_enums::AttemptStatus,
) -> common_enums::AttemptStatus {
    match item {
        PaypalExtendedAuthorizationStatus::Created
        | PaypalExtendedAuthorizationStatus::Captured
        | PaypalExtendedAuthorizationStatus::PartiallyCaptured => {
            common_enums::AttemptStatus::Authorized
        }
        PaypalExtendedAuthorizationStatus::Pending => common_enums::AttemptStatus::Pending,
        PaypalExtendedAuthorizationStatus::Denied | PaypalExtendedAuthorizationStatus::Voided => {
            common_enums::AttemptStatus::Failure
        }
        PaypalExtendedAuthorizationStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal extended authorization status received; retaining previous status {:?}",
                prev_status
            );
            prev_status
        }
    }
}

fn is_extend_authorization_applied(
    item: PaypalExtendedAuthorizationStatus,
) -> Option<common_types::primitive_wrappers::ExtendedAuthorizationAppliedBool> {
    match item {
        PaypalExtendedAuthorizationStatus::Created
        | PaypalExtendedAuthorizationStatus::Captured
        | PaypalExtendedAuthorizationStatus::PartiallyCaptured => {
            Some(common_types::primitive_wrappers::ExtendedAuthorizationAppliedBool::from(true))
        }
        PaypalExtendedAuthorizationStatus::Pending | PaypalExtendedAuthorizationStatus::Unknown => {
            None
        }
        PaypalExtendedAuthorizationStatus::Denied | PaypalExtendedAuthorizationStatus::Voided => {
            Some(common_types::primitive_wrappers::ExtendedAuthorizationAppliedBool::from(false))
        }
    }
}

impl<F>
    TryFrom<
        ResponseRouterData<
            F,
            PaypalIncrementalAuthResponse,
            PaymentsIncrementalAuthorizationData,
            PaymentsResponseData,
        >,
    > for RouterData<F, PaymentsIncrementalAuthorizationData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            F,
            PaypalIncrementalAuthResponse,
            PaymentsIncrementalAuthorizationData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let status = get_incremental_authorization_status(
            item.response.status,
            common_enums::AuthorizationStatus::Unresolved,
        );
        Ok(Self {
            response: Ok(PaymentsResponseData::IncrementalAuthorizationResponse {
                status,
                error_code: None,
                error_message: None,
                connector_authorization_id: Some(item.response.id),
            }),
            ..item.data
        })
    }
}

impl TryFrom<PaymentsExtendAuthorizationResponseRouterData<PaypalExtendedAuthResponse>>
    for PaymentsExtendAuthorizationRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PaymentsExtendAuthorizationResponseRouterData<PaypalExtendedAuthResponse>,
    ) -> Result<Self, Self::Error> {
        let extend_authorization_response = ExtendedAuthorizationResponseData {
            extended_authentication_applied: is_extend_authorization_applied(
                item.response.status.clone(),
            ),
            capture_before: item.response.expiration_time,
            extended_authorization_last_applied_at: item.response.create_time,
        };

        let connector_response = Some(ConnectorResponseData::new(
            None,
            None,
            Some(extend_authorization_response),
            None,
        ));

        let status =
            get_extended_auth_attempt_status(item.response.status.clone(), item.data.status);
        let response = if is_payment_failure(status) {
            let reason = item
                .response
                .status_details
                .and_then(|status_details| status_details.reason.map(|reason| reason.to_string()));

            Err(ErrorResponse {
                code: reason.clone().unwrap_or(NO_ERROR_CODE.to_string()),
                message: reason.clone().unwrap_or(NO_ERROR_MESSAGE.to_string()),
                reason,
                status_code: item.http_code,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            })
        } else {
            Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::NoResponseId,
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            })
        };

        Ok(Self {
            status,
            response,
            connector_response,
            ..item.data
        })
    }
}

#[derive(Debug)]
pub enum PaypalAuthType {
    TemporaryAuth,
    AuthWithDetails(PaypalConnectorCredentials),
}

#[derive(Debug)]
pub enum PaypalConnectorCredentials {
    StandardIntegration(StandardFlowCredentials),
    PartnerIntegration(PartnerFlowCredentials),
}

impl PaypalConnectorCredentials {
    pub fn get_client_id(&self) -> Secret<String> {
        match self {
            Self::StandardIntegration(item) => item.client_id.clone(),
            Self::PartnerIntegration(item) => item.client_id.clone(),
        }
    }

    pub fn get_client_secret(&self) -> Secret<String> {
        match self {
            Self::StandardIntegration(item) => item.client_secret.clone(),
            Self::PartnerIntegration(item) => item.client_secret.clone(),
        }
    }

    pub fn get_payer_id(&self) -> Option<Secret<String>> {
        match self {
            Self::StandardIntegration(_) => None,
            Self::PartnerIntegration(item) => Some(item.payer_id.clone()),
        }
    }

    pub fn generate_authorization_value(&self) -> String {
        let auth_id = format!(
            "{}:{}",
            self.get_client_id().expose(),
            self.get_client_secret().expose(),
        );
        format!("Basic {}", consts::BASE64_ENGINE.encode(auth_id))
    }
}

#[derive(Debug)]
pub struct StandardFlowCredentials {
    pub(super) client_id: Secret<String>,
    pub(super) client_secret: Secret<String>,
}

#[derive(Debug)]
pub struct PartnerFlowCredentials {
    pub(super) client_id: Secret<String>,
    pub(super) client_secret: Secret<String>,
    pub(super) payer_id: Secret<String>,
}

impl PaypalAuthType {
    pub fn get_credentials(
        &self,
    ) -> CustomResult<&PaypalConnectorCredentials, errors::ConnectorError> {
        match self {
            Self::TemporaryAuth => Err(errors::ConnectorError::InvalidConnectorConfig {
                config: "TemporaryAuth found in connector_account_details",
            }
            .into()),
            Self::AuthWithDetails(credentials) => Ok(credentials),
        }
    }
}

impl TryFrom<&ConnectorAuthType> for PaypalAuthType {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth_type {
            ConnectorAuthType::BodyKey { api_key, key1 } => Ok(Self::AuthWithDetails(
                PaypalConnectorCredentials::StandardIntegration(StandardFlowCredentials {
                    client_id: key1.to_owned(),
                    client_secret: api_key.to_owned(),
                }),
            )),
            ConnectorAuthType::SignatureKey {
                api_key,
                key1,
                api_secret,
            } => Ok(Self::AuthWithDetails(
                PaypalConnectorCredentials::PartnerIntegration(PartnerFlowCredentials {
                    client_id: key1.to_owned(),
                    client_secret: api_key.to_owned(),
                    payer_id: api_secret.to_owned(),
                }),
            )),
            ConnectorAuthType::TemporaryAuth => Ok(Self::TemporaryAuth),
            _ => Err(errors::ConnectorError::FailedToObtainAuthType)?,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalOrderStatus {
    Pending,
    Completed,
    Voided,
    Created,
    Saved,
    PayerActionRequired,
    Approved,
    #[serde(other)]
    Unknown,
}

pub(crate) fn get_order_status(
    item: PaypalOrderStatus,
    intent: PaypalPaymentIntent,
    prev_status: storage_enums::AttemptStatus,
) -> storage_enums::AttemptStatus {
    match item {
        PaypalOrderStatus::Completed => {
            if intent == PaypalPaymentIntent::Authorize {
                storage_enums::AttemptStatus::Authorized
            } else {
                storage_enums::AttemptStatus::Charged
            }
        }
        PaypalOrderStatus::Voided => storage_enums::AttemptStatus::Voided,
        PaypalOrderStatus::Created | PaypalOrderStatus::Saved | PaypalOrderStatus::Pending => {
            storage_enums::AttemptStatus::Pending
        }
        PaypalOrderStatus::Approved => storage_enums::AttemptStatus::AuthenticationSuccessful,
        PaypalOrderStatus::PayerActionRequired => {
            storage_enums::AttemptStatus::AuthenticationPending
        }
        PaypalOrderStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal order status received; retaining previous status {:?}",
                prev_status
            );
            prev_status
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentsCollectionItem {
    amount: OrderAmount,
    expiration_time: Option<String>,
    id: String,
    final_capture: Option<bool>,
    status: PaypalPaymentStatus,
    processor_response: Option<ProcessorResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessorResponse {
    avs_code: Option<String>,
    cvv_code: Option<String>,
    response_code: Option<String>,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct PaymentsCollection {
    authorizations: Option<Vec<PaymentsCollectionItem>>,
    captures: Option<Vec<PaymentsCollectionItem>>,
    /// Only listed by the orders endpoint (`GET v2/checkout/orders/{id}`); the captures and
    /// authorizations endpoints do not return refunds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refunds: Option<Vec<PaymentsRefundItem>>,
}

/// A refund of the order as `purchase_units[].payments.refunds[]` lists it. Every field is
/// optional so one odd entry cannot make the sync of a charged payment fail to parse; entries
/// that miss what the reconciliation needs are skipped when the reported activity is built.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentsRefundItem {
    /// The same id the refund Execute/RSync flows store as `connector_refund_id`.
    id: Option<String>,
    /// CANCELLED, FAILED, PENDING or COMPLETED; kept as text so a new value cannot break parsing.
    status: Option<String>,
    amount: Option<PaymentsRefundAmount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentsRefundAmount {
    currency_code: Option<String>,
    /// Major units as text, e.g. "25.00".
    value: Option<StringMajorUnit>,
}

/// Maps the status of a PayPal refund to the Hyperswitch refund status. A status this
/// connector does not know yet stays `Pending` instead of being reported as a final outcome.
fn map_reported_refund_status(status: Option<&str>) -> storage_enums::RefundStatus {
    match status {
        Some("COMPLETED") => storage_enums::RefundStatus::Success,
        Some("FAILED" | "CANCELLED") => storage_enums::RefundStatus::Failure,
        Some("PENDING") => storage_enums::RefundStatus::Pending,
        _ => storage_enums::RefundStatus::Pending,
    }
}

impl PaymentsRefundItem {
    /// `None` (with a warning) when the entry lacks an id or an amount, or when the amount is
    /// not in the currency of the payment.
    fn to_reported_refund(
        &self,
        currency: storage_enums::Currency,
        amount_converter: &dyn AmountConvertor<Output = StringMajorUnit>,
    ) -> Option<ConnectorReportedRefund> {
        let connector_refund_id = self.id.clone().filter(|id| !id.is_empty());
        let amount = self.amount.as_ref();
        let (Some(connector_refund_id), Some(value)) = (
            connector_refund_id,
            amount.and_then(|amount| amount.value.clone()),
        ) else {
            router_env::logger::warn!(
                "paypal: refund of the order without id or amount; not reported"
            );
            return None;
        };
        let currency_matches = amount
            .and_then(|amount| amount.currency_code.as_deref())
            .is_none_or(|code| code.eq_ignore_ascii_case(&currency.to_string()));
        if !currency_matches {
            router_env::logger::warn!(
                "paypal: refund of the order in a different currency than the payment; not reported"
            );
            return None;
        }
        let amount = utils::convert_back_amount_to_minor_units(amount_converter, value, currency)
            .inspect_err(|_| {
                router_env::logger::warn!(
                    "paypal: refund amount of the order could not be converted; not reported"
                );
            })
            .ok()?;
        Some(ConnectorReportedRefund {
            amount_is_remaining_balance: false,
            amount_is_cumulative_total: false,
            connector_refund_id,
            amount,
            status: map_reported_refund_status(self.status.as_deref()),
        })
    }
}

impl PaypalOrdersResponse {
    /// Refunds of the order as reported activity, including the ones made outside Hyperswitch
    /// (PayPal dashboard), or `None` when there is nothing to report. The reconciliation matches
    /// the ones Hyperswitch already has by `connector_refund_id`.
    pub fn reported_activity(
        &self,
        currency: storage_enums::Currency,
        amount_converter: &dyn AmountConvertor<Output = StringMajorUnit>,
    ) -> Option<ConnectorReportedActivity> {
        let refunds: Vec<ConnectorReportedRefund> = self
            .purchase_units
            .iter()
            .filter_map(|unit| unit.payments.refunds.as_ref())
            .flatten()
            .filter_map(|refund| refund.to_reported_refund(currency, amount_converter))
            .collect();
        (!refunds.is_empty()).then_some(ConnectorReportedActivity {
            refunds,
            dispute: None,
        })
    }
}

/// A charged (fully or partially) attempt is the only one the sync reads through the orders
/// endpoint to find refunds made outside Hyperswitch (see
/// `Connector::syncs_refunds_and_disputes_on_payment_sync`).
pub fn is_settled_attempt(status: storage_enums::AttemptStatus) -> bool {
    matches!(
        status,
        storage_enums::AttemptStatus::Charged | storage_enums::AttemptStatus::PartialCharged
    )
}

/// Closes the payment sync of an attempt: attaches the reported refunds and keeps a settled
/// attempt from moving to a weaker status.
///
/// A `Charged` or `PartialCharged` attempt must never be downgraded by a sync, so if PayPal
/// reports anything weaker the current status is kept (the refunds still reach the
/// reconciliation). A failure response of such a sync is replaced by a successful one with the
/// same id so the router does not mark a real charge as failed.
///
/// `orders_sync_of_card` is true when a settled card attempt was synced through the orders
/// endpoint instead of the captures or authorizations one. That response is richer than the
/// one those return, so the connector metadata and the mandate reference it builds are dropped
/// to leave what the attempt already stores exactly as it was (the orders response of an
/// authorize-intent order would otherwise rewrite `capture_id` and `psync_flow`).
pub fn finish_payment_sync<F, T>(
    mut router_data: RouterData<F, T, PaymentsResponseData>,
    attempt_status: storage_enums::AttemptStatus,
    attempt_connector_transaction_id: &ResponseId,
    activity: Option<ConnectorReportedActivity>,
    orders_sync_of_card: bool,
) -> RouterData<F, T, PaymentsResponseData> {
    if is_settled_attempt(attempt_status) && !is_settled_attempt(router_data.status) {
        router_env::logger::warn!(
            reported_status = ?router_data.status,
            "paypal: weaker status reported for a charged attempt; keeping the current one"
        );
        router_data.status = attempt_status;
        if router_data.response.is_err() {
            router_data.response = Ok(PaymentsResponseData::TransactionResponse {
                resource_id: attempt_connector_transaction_id.clone(),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                charges: None,
                network_txn_link_id: None,
                payment_account_reference: None,
                authentication_data: None,
            });
        }
    }
    if orders_sync_of_card {
        if let Ok(PaymentsResponseData::TransactionResponse {
            connector_metadata,
            mandate_reference,
            ..
        }) = router_data.response.as_mut()
        {
            *connector_metadata = None;
            **mandate_reference = None;
        }
    }
    if let Some(activity) = activity {
        match router_data.connector_response.as_mut() {
            Some(connector_response) => connector_response.set_reported_activity(activity),
            None => {
                router_data.connector_response =
                    Some(ConnectorResponseData::with_reported_activity(activity));
            }
        }
    }
    router_data
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct PurchaseUnitItem {
    pub reference_id: Option<String>,
    pub invoice_id: Option<String>,
    pub payments: PaymentsCollection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalThreeDsResponse {
    id: String,
    status: PaypalOrderStatus,
    links: Vec<PaypalLinks>,
}

fn auth_success_response() -> PaymentsResponseData {
    PaymentsResponseData::TransactionResponse {
        resource_id: ResponseId::NoResponseId,
        redirection_data: Box::new(None),
        mandate_reference: Box::new(None),
        connector_metadata: None,
        network_txn_id: None,
        network_txn_link_id: None,
        connector_response_reference_id: None,
        incremental_authorization_allowed: None,
        authentication_data: None,
        charges: None,
        payment_account_reference: None,
    }
}

fn validate_liability_response(
    liability_response: PaypalLiabilityResponse,
) -> Result<PaymentsResponseData, Box<ErrorResponse>> {
    let three_ds = &liability_response
        .payment_source
        .card
        .authentication_result
        .three_d_secure;
    let auth_result = &liability_response.payment_source.card.authentication_result;

    let allowed = matches!(
        (
            three_ds.enrollment_status.as_ref(),
            three_ds.authentication_status.as_ref(),
            auth_result.liability_shift.clone(),
        ),
        (
            Some(EnrollmentStatus::Ready),
            Some(AuthenticationStatus::Success),
            LiabilityShift::Possible,
        ) | (
            Some(EnrollmentStatus::Ready),
            Some(AuthenticationStatus::Attempted),
            LiabilityShift::Possible,
        ) | (Some(EnrollmentStatus::NotReady), None, LiabilityShift::No)
            | (
                Some(EnrollmentStatus::Unavailable),
                None,
                LiabilityShift::No
            )
            | (Some(EnrollmentStatus::Bypassed), None, LiabilityShift::No)
    );

    if allowed {
        Ok(auth_success_response())
    } else {
        let reason = format!(
            "{} Connector Responded with LiabilityShift: {:?}, EnrollmentStatus: {:?}, and AuthenticationStatus: {:?}",
            constants::CANNOT_CONTINUE_AUTH,
            auth_result.liability_shift,
            three_ds
                .enrollment_status
                .clone()
                .unwrap_or(EnrollmentStatus::Null),
            three_ds
                .authentication_status
                .clone()
                .unwrap_or(AuthenticationStatus::Null),
        );

        Err(Box::new(ErrorResponse {
            attempt_status: Some(enums::AttemptStatus::Failure),
            code: NO_ERROR_CODE.to_string(),
            message: NO_ERROR_MESSAGE.to_string(),
            connector_transaction_id: None,
            connector_response_reference_id: None,
            reason: Some(reason),
            status_code: 400, // Will be overridden by caller
            network_advice_code: None,
            network_decline_code: None,
            network_error_message: None,
            connector_metadata: None,
        }))
    }
}

impl TryFrom<PaypalPostAuthenticateResponse> for PaymentsResponseData {
    type Error = ErrorResponse;

    fn try_from(response: PaypalPostAuthenticateResponse) -> Result<Self, Self::Error> {
        match response {
            PaypalPostAuthenticateResponse::PaypalNonLiabilityResponse(_) => {
                Ok(auth_success_response())
            }
            PaypalPostAuthenticateResponse::PaypalLiabilityResponse(liability_response) => {
                validate_liability_response(liability_response).map_err(|e| *e)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalLiabilityResponse {
    pub payment_source: CardParams,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalNonLiabilityResponse {
    payment_source: CardsData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PaypalPostAuthenticateResponse {
    PaypalLiabilityResponse(PaypalLiabilityResponse),
    PaypalNonLiabilityResponse(PaypalNonLiabilityResponse),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardParams {
    pub card: AuthResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub authentication_result: PaypalThreeDsParams,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalThreeDsParams {
    pub liability_shift: LiabilityShift,
    pub three_d_secure: ThreeDsCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeDsCheck {
    pub enrollment_status: Option<EnrollmentStatus>,
    pub authentication_status: Option<AuthenticationStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LiabilityShift {
    Possible,
    No,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EnrollmentStatus {
    Null,
    #[serde(rename = "Y")]
    Ready,
    #[serde(rename = "N")]
    NotReady,
    #[serde(rename = "U")]
    Unavailable,
    #[serde(rename = "B")]
    Bypassed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthenticationStatus {
    Null,
    #[serde(rename = "Y")]
    Success,
    #[serde(rename = "N")]
    Failed,
    #[serde(rename = "R")]
    Rejected,
    #[serde(rename = "A")]
    Attempted,
    #[serde(rename = "U")]
    Unable,
    #[serde(rename = "C")]
    ChallengeRequired,
    #[serde(rename = "I")]
    InfoOnly,
    #[serde(rename = "D")]
    Decoupled,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalOrdersResponse {
    id: String,
    intent: PaypalPaymentIntent,
    // PayPal can omit the top-level order `status` in some Orders v2 responses (observed in PSync
    // for an order whose only capture was `DECLINED`). This field is kept optional so the response
    // still deserializes when it is absent. The attempt status is not derived from this field
    // anyway: for orders it is taken from the capture/authorization status inside `purchase_units`
    // (see `TryFrom<ResponseRouterData<F, PaypalOrdersResponse, ..>>`).
    status: Option<PaypalOrderStatus>,
    purchase_units: Vec<PurchaseUnitItem>,
    payment_source: Option<PaymentSourceItemResponse>,
    payer: Option<Payer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalLinks {
    href: Option<Url>,
    rel: String,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct RedirectPurchaseUnitItem {
    pub invoice_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalRedirectResponse {
    id: String,
    intent: PaypalPaymentIntent,
    status: PaypalOrderStatus,
    purchase_units: Vec<RedirectPurchaseUnitItem>,
    links: Vec<PaypalLinks>,
    payment_source: Option<PaymentSourceItemResponse>,
    payer: Option<Payer>,
}

// Note: Don't change order of deserialization of variant, priority is in descending order
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum PaypalAuthResponse {
    PaypalOrdersResponse(PaypalOrdersResponse),
    PaypalRedirectResponse(PaypalRedirectResponse),
    PaypalThreeDsResponse(PaypalThreeDsResponse),
}

// Note: Don't change order of deserialization of variant, priority is in descending order
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PaypalSyncResponse {
    PaypalOrdersSyncResponse(PaypalOrdersResponse),
    PaypalThreeDsSyncResponse(PaypalThreeDsSyncResponse),
    PaypalRedirectSyncResponse(PaypalRedirectResponse),
    PaypalPaymentsSyncResponse(PaypalPaymentsSyncResponse),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalPaymentsSyncResponse {
    id: String,
    status: PaypalPaymentStatus,
    amount: OrderAmount,
    invoice_id: Option<String>,
    supplementary_data: PaypalSupplementaryData,
    payer: Option<Payer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalThreeDsSyncResponse {
    id: String,
    status: PaypalOrderStatus,
    // provided to separated response of card's 3DS from other
    payment_source: CardsData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardsData {
    card: CardDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardDetails {
    last_digits: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalMeta {
    pub authorize_id: Option<String>,
    pub capture_id: Option<String>,
    pub incremental_authorization_id: Option<String>,
    pub psync_flow: PaypalPaymentIntent,
    pub next_action: Option<NextActionCall>,
    pub order_id: Option<String>,
    /// Set only for cards charged through BCDC (guest checkout); absent for every other
    /// payment so the stored metadata of ACDC and wallet payments is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_flow: Option<PaypalCardFlow>,
}

/// Selects how PayPal charges a card. Without the selector a card is charged through ACDC.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PaypalCardFlow {
    /// PayPal guest card checkout: `confirm-guest-payment` on a bare order.
    Bcdc,
}

/// Payment metadata key that selects the card flow of the payment.
pub const PAYPAL_CARD_FLOW_METADATA_KEY: &str = "paypal_card_flow";
/// Value of [`PAYPAL_CARD_FLOW_METADATA_KEY`] that selects BCDC.
pub const PAYPAL_CARD_FLOW_BCDC: &str = "bcdc";
/// Payment metadata keys with the buyer document (same keys as the izipay connector).
const BUYER_DOCUMENT_TYPE_KEY: &str = "buyer_document_type";
const BUYER_DOCUMENT_NUMBER_KEY: &str = "buyer_document_number";

fn metadata_selects_bcdc(metadata: Option<&serde_json::Value>) -> bool {
    metadata
        .and_then(|metadata| metadata.get(PAYPAL_CARD_FLOW_METADATA_KEY))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|flow| flow == PAYPAL_CARD_FLOW_BCDC)
}

/// A card payment is charged through BCDC only when the payment metadata selects it.
pub fn is_bcdc_card_payment(request: &PaymentsAuthorizeData) -> bool {
    matches!(request.payment_method_data, PaymentMethodData::Card(_))
        && metadata_selects_bcdc(request.metadata.as_ref())
}

/// The return from the 3DS challenge of a BCDC order. Only the marker stored with the pre
/// authentication response identifies it: the payment metadata is caller input and must never
/// switch off the liability shift check of an ACDC payment.
pub fn is_bcdc_complete_authorize(request: &CompleteAuthorizeData) -> bool {
    request
        .connector_meta
        .clone()
        .and_then(|meta| serde_json::from_value::<PaypalMeta>(meta).ok())
        .is_some_and(|meta| meta.card_flow == Some(PaypalCardFlow::Bcdc))
}

/// BCDC creates a guest payer, so there is nothing to vault for later off session charges.
pub fn reject_bcdc_mandate(
    setup_future_usage: Option<enums::FutureUsage>,
) -> Result<(), error_stack::Report<errors::ConnectorError>> {
    match setup_future_usage {
        Some(enums::FutureUsage::OffSession) => Err(errors::ConnectorError::NotSupported {
            message: "Saving the card for off session payments".to_string(),
            connector: "Paypal card guest checkout (BCDC)".into(),
        }
        .into()),
        Some(enums::FutureUsage::OnSession) | None => Ok(()),
    }
}

/// Body of `v2/checkout/orders` for a BCDC payment: a bare order, the card comes later with
/// `confirm-guest-payment`.
#[derive(Debug, Serialize)]
pub struct PaypalBcdcOrderRequest {
    intent: PaypalPaymentIntent,
    purchase_units: Vec<PaypalBcdcPurchaseUnit>,
    application_context: PaypalBcdcApplicationContext,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcPurchaseUnit {
    reference_id: String,
    invoice_id: String,
    amount: OrderAmount,
    #[serde(skip_serializing_if = "Option::is_none")]
    payee: Option<Payee>,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcApplicationContext {
    shipping_preference: ShippingPreference,
}

impl TryFrom<(&CreateOrderRouterData, StringMajorUnit)> for PaypalBcdcOrderRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (item, amount): (&CreateOrderRouterData, StringMajorUnit),
    ) -> Result<Self, Self::Error> {
        if item.request.setup_mandate_details.is_some() {
            reject_bcdc_mandate(Some(enums::FutureUsage::OffSession))?;
        }
        let paypal_auth = PaypalAuthType::try_from(&item.connector_auth_type)?;
        let intent = if item.request.is_auto_capture() {
            PaypalPaymentIntent::Capture
        } else {
            PaypalPaymentIntent::Authorize
        };
        Ok(Self {
            intent,
            purchase_units: vec![PaypalBcdcPurchaseUnit {
                reference_id: item.connector_request_reference_id.clone(),
                invoice_id: item.connector_request_reference_id.clone(),
                amount: OrderAmount {
                    currency_code: item.request.currency,
                    value: amount,
                },
                payee: get_payee(&paypal_auth),
            }],
            // The buyer is not asked for a shipping address, PayPal rejects the confirmation
            // of a guest payment on an order that still needs one (SHIPPING_ADDRESS_MISSING).
            application_context: PaypalBcdcApplicationContext {
                shipping_preference: ShippingPreference::NoShipping,
            },
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalBcdcOrderResponse {
    id: String,
}

impl
    TryFrom<
        ResponseRouterData<
            CreateOrder,
            PaypalBcdcOrderResponse,
            CreateOrderRequestData,
            PaymentsResponseData,
        >,
    > for CreateOrderRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            CreateOrder,
            PaypalBcdcOrderResponse,
            CreateOrderRequestData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(PaymentsResponseData::PaymentsCreateOrderResponse {
                order_id: item.response.id,
                session_token: None,
            }),
            ..item.data
        })
    }
}

/// Body of `confirm-guest-payment`: the card, the billing address and the buyer.
#[derive(Debug, Serialize)]
pub struct PaypalBcdcConfirmRequest {
    payment_source: PaypalBcdcPaymentSource,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcPaymentSource {
    card: PaypalBcdcCard,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcCard {
    number: cards::CardNumber,
    expiry: Secret<String>,
    security_code: Secret<String>,
    /// Required by PayPal in combo card markets (e.g. BR); omitted when unknown.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    card_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Secret<String>>,
    billing_address: PaypalBcdcBillingAddress,
    attributes: PaypalBcdcCardAttributes,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcBillingAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    address_line_1: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address_line_2: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_area_1: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin_area_2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postal_code: Option<Secret<String>>,
    country_code: enums::CountryAlpha2,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcCardAttributes {
    customer: PaypalBcdcCustomer,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcCustomer {
    name: PaypalBcdcCustomerName,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_address: Option<Email>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_document: Option<PaypalBcdcIdentityDocument>,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcCustomerName {
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    surname: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
struct PaypalBcdcIdentityDocument {
    #[serde(rename = "type")]
    document_type: String,
    value: Secret<String>,
}

/// The buyer document (CPF, CNPJ, ...) travels in the payment metadata; PayPal needs it only
/// in some markets, so it is sent only when both the type and the number are there.
fn get_bcdc_identity_document(
    metadata: Option<&serde_json::Value>,
) -> Option<PaypalBcdcIdentityDocument> {
    let text = |key: &str| {
        metadata
            .and_then(|metadata| metadata.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    Some(PaypalBcdcIdentityDocument {
        document_type: text(BUYER_DOCUMENT_TYPE_KEY)?.to_string(),
        value: Secret::new(text(BUYER_DOCUMENT_NUMBER_KEY)?.to_string()),
    })
}

/// CREDIT or DEBIT: the payment method type first, the card's own type as fallback.
fn get_bcdc_card_type(
    payment_method_type: Option<storage_enums::PaymentMethodType>,
    card_type: Option<&str>,
) -> Option<&'static str> {
    match payment_method_type {
        Some(storage_enums::PaymentMethodType::Credit) => Some("CREDIT"),
        Some(storage_enums::PaymentMethodType::Debit) => Some("DEBIT"),
        _ => card_type.and_then(|card_type| {
            let card_type = card_type.trim();
            if card_type.eq_ignore_ascii_case("credit") {
                Some("CREDIT")
            } else if card_type.eq_ignore_ascii_case("debit") {
                Some("DEBIT")
            } else {
                None
            }
        }),
    }
}

impl TryFrom<&PaymentsPreAuthenticateRouterData> for PaypalBcdcConfirmRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaymentsPreAuthenticateRouterData) -> Result<Self, Self::Error> {
        let PaymentMethodData::Card(card) = &item.request.payment_method_data else {
            return Err(errors::ConnectorError::NotSupported {
                message: "Payment method".to_string(),
                connector: "Paypal card guest checkout (BCDC)".into(),
            }
            .into());
        };
        let billing = item.get_billing_address()?;
        let country_code = *billing.get_country()?;

        let billing_full_name = item.get_optional_billing_full_name();
        let given_name = billing.get_optional_first_name();
        let surname = billing.get_optional_last_name();
        // Without a billing name the card holder name is split on its first space.
        let (given_name, surname) = match (given_name, surname) {
            (None, None) => card
                .card_holder_name
                .as_ref()
                .map(|holder| {
                    let holder = holder.peek().trim();
                    match holder.split_once(' ') {
                        Some((first, rest)) => (
                            Some(Secret::new(first.to_string())),
                            Some(Secret::new(rest.trim().to_string())),
                        ),
                        None => (Some(Secret::new(holder.to_string())), None),
                    }
                })
                .unwrap_or((None, None)),
            names => names,
        };

        let metadata = item.request.metadata.as_ref().map(PeekInterface::peek);

        Ok(Self {
            payment_source: PaypalBcdcPaymentSource {
                card: PaypalBcdcCard {
                    number: card.card_number.clone(),
                    expiry: card.get_expiry_date_as_yyyymm("-"),
                    security_code: card.card_cvc.clone(),
                    card_type: get_bcdc_card_type(
                        item.request.payment_method_type,
                        card.card_type.as_deref(),
                    ),
                    name: billing_full_name.or_else(|| card.card_holder_name.clone()),
                    billing_address: PaypalBcdcBillingAddress {
                        address_line_1: billing.get_optional_line1(),
                        address_line_2: billing.get_optional_line2(),
                        admin_area_1: billing.get_optional_state(),
                        admin_area_2: billing.get_optional_city(),
                        postal_code: billing.get_optional_zip(),
                        country_code,
                    },
                    attributes: PaypalBcdcCardAttributes {
                        customer: PaypalBcdcCustomer {
                            name: PaypalBcdcCustomerName {
                                given_name,
                                surname,
                            },
                            email_address: item
                                .request
                                .email
                                .clone()
                                .or_else(|| item.get_optional_billing_email()),
                            identity_document: get_bcdc_identity_document(metadata),
                        },
                    },
                },
            },
        })
    }
}

/// Response of `confirm-guest-payment`. Only what the flow needs is read: the payer data of the
/// guest account stays out of the logs and the stored response.
#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalBcdcConfirmResponse {
    id: String,
    status: PaypalOrderStatus,
    #[serde(default)]
    links: Vec<PaypalLinks>,
}

impl
    TryFrom<
        ResponseRouterData<
            PreAuthenticate,
            PaypalBcdcConfirmResponse,
            PaymentsPreAuthenticateData,
            PaymentsResponseData,
        >,
    > for PaymentsPreAuthenticateRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            PreAuthenticate,
            PaypalBcdcConfirmResponse,
            PaymentsPreAuthenticateData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let order_id = item.response.id;
        let transaction_response =
            |redirection_data: Option<RedirectForm>, psync_flow: PaypalPaymentIntent| {
                PaymentsResponseData::TransactionResponse {
                    resource_id: ResponseId::ConnectorTransactionId(order_id.clone()),
                    redirection_data: Box::new(redirection_data),
                    mandate_reference: Box::new(None),
                    connector_metadata: Some(serde_json::json!(PaypalMeta {
                        authorize_id: None,
                        capture_id: None,
                        incremental_authorization_id: None,
                        psync_flow,
                        next_action: None,
                        order_id: None,
                        card_flow: Some(PaypalCardFlow::Bcdc),
                    })),
                    network_txn_id: None,
                    network_txn_link_id: None,
                    connector_response_reference_id: Some(order_id.clone()),
                    incremental_authorization_allowed: None,
                    authentication_data: None,
                    charges: None,
                    payment_account_reference: None,
                }
            };
        match item.response.status {
            // The card is accepted: the order is ready to be captured or authorized.
            PaypalOrderStatus::Approved => Ok(Self {
                status: storage_enums::AttemptStatus::AuthenticationSuccessful,
                // No capture or authorization exists until the settle call, so a sync before
                // it reads the order, like in the 3DS branch.
                response: Ok(transaction_response(
                    None,
                    PaypalPaymentIntent::Authenticate,
                )),
                ..item.data
            }),
            // The issuer asks for 3DS: the shopper completes it on PayPal's page and comes
            // back to the complete authorize url, where the order is captured or authorized.
            PaypalOrderStatus::PayerActionRequired => {
                let link = get_redirect_url(item.response.links)?;
                let redirection_data =
                    paypal_threeds_link((link, item.data.request.complete_authorize_url.clone()))?;
                Ok(Self {
                    status: storage_enums::AttemptStatus::AuthenticationPending,
                    // No capture or authorization exists yet, the order itself is synced.
                    response: Ok(transaction_response(
                        Some(redirection_data),
                        PaypalPaymentIntent::Authenticate,
                    )),
                    ..item.data
                })
            }
            PaypalOrderStatus::Created
            | PaypalOrderStatus::Saved
            | PaypalOrderStatus::Pending
            | PaypalOrderStatus::Completed
            | PaypalOrderStatus::Voided
            | PaypalOrderStatus::Unknown => Ok(Self {
                status: storage_enums::AttemptStatus::Failure,
                response: Err(ErrorResponse {
                    code: NO_ERROR_CODE.to_string(),
                    message: NO_ERROR_MESSAGE.to_string(),
                    reason: Some(format!(
                        "Unexpected order status {:?} after confirming the guest payment",
                        item.response.status
                    )),
                    status_code: item.http_code,
                    attempt_status: Some(storage_enums::AttemptStatus::Failure),
                    connector_transaction_id: Some(order_id),
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                }),
                ..item.data
            }),
        }
    }
}

/// Body of the capture and authorize calls of an order: PayPal takes an empty object.
#[derive(Debug, Serialize)]
pub struct PaypalEmptyRequest {}

// Keys of the sender profile data dictionary expected by PayPal's Risk-as-a-Service API
pub const STC_SENDER_ACCOUNT_ID: &str = "sender_account_id";
pub const STC_SENDER_FIRST_NAME: &str = "sender_first_name";
pub const STC_SENDER_LAST_NAME: &str = "sender_last_name";
pub const STC_SENDER_EMAIL: &str = "sender_email";
pub const STC_SENDER_PHONE: &str = "sender_phone";
pub const STC_SENDER_COUNTRY_CODE: &str = "sender_country_code";

/// Request for PayPal's Risk-as-a-Service Set Transaction Context (STC) API
/// Ref: https://developer.paypal.com/api/limited-release/raas/v1/#transaction-contexts_set
#[derive(Debug, Serialize)]
pub struct PaypalSetTransactionContextRequest {
    pub tracking_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub additional_data: Vec<PaypalAdditionalDataItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalAdditionalDataItem {
    pub key: String,
    pub value: Secret<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaypalSetTransactionContextResponse {
    pub tracking_id: Option<String>,
    pub additional_data: Option<Vec<PaypalAdditionalDataItem>>,
}

/// Whether the Set Transaction Context (STC) preprocessing call is enabled for the merchant
/// (via the `enable_stc` flag in the merchant connector account metadata).
pub fn is_stc_enabled(connector_meta_data: &Option<common_utils::pii::SecretSerdeValue>) -> bool {
    PaypalConnectorMetadataObject::try_from(connector_meta_data)
        .ok()
        .and_then(|metadata| metadata.enable_stc)
        .unwrap_or(false)
}

impl PaypalSetTransactionContextRequest {
    pub fn build(
        router_data: &PaymentsPreAuthenticateRouterData,
    ) -> Result<Self, error_stack::Report<errors::ConnectorError>> {
        let sender_account_id = router_data
            .customer_id
            .as_ref()
            .map(|customer_id| customer_id.get_string_repr().to_string());
        let sender_first_name = router_data.get_optional_billing_first_name();
        let sender_last_name = router_data.get_optional_billing_last_name();
        let sender_email = router_data
            .get_optional_billing_email()
            .or_else(|| router_data.request.email.clone());
        let sender_phone = router_data.get_optional_billing_phone_number();
        let sender_country_code = router_data.get_optional_billing_country();

        let mut additional_data = Vec::new();
        let mut push = |key: &str, value: Option<String>| {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                additional_data.push(PaypalAdditionalDataItem {
                    key: key.to_string(),
                    value: Secret::new(value),
                });
            }
        };
        push(STC_SENDER_ACCOUNT_ID, sender_account_id);
        push(
            STC_SENDER_FIRST_NAME,
            sender_first_name.map(|name| name.peek().clone()),
        );
        push(
            STC_SENDER_LAST_NAME,
            sender_last_name.map(|name| name.peek().clone()),
        );
        push(
            STC_SENDER_EMAIL,
            sender_email.map(|email| email.peek().clone()),
        );
        push(STC_SENDER_PHONE, sender_phone.map(|phone| phone.expose()));
        push(
            STC_SENDER_COUNTRY_CODE,
            sender_country_code.map(|country| country.to_string()),
        );
        Ok(Self {
            tracking_id: router_data.connector_request_reference_id.clone(),
            additional_data,
        })
    }
}

fn get_id_based_on_intent(
    intent: &PaypalPaymentIntent,
    purchase_unit: &PurchaseUnitItem,
) -> CustomResult<String, errors::ConnectorError> {
    || -> _ {
        match intent {
            PaypalPaymentIntent::Capture => Some(
                purchase_unit
                    .payments
                    .captures
                    .clone()?
                    .into_iter()
                    .next()?
                    .id,
            ),
            PaypalPaymentIntent::Authorize => Some(
                purchase_unit
                    .payments
                    .authorizations
                    .clone()?
                    .into_iter()
                    .next()?
                    .id,
            ),
            PaypalPaymentIntent::Authenticate | PaypalPaymentIntent::Unknown => None,
        }
    }()
    .ok_or_else(|| errors::ConnectorError::MissingConnectorTransactionID.into())
}

fn extract_incremental_authorization_id(response: &PaypalOrdersResponse) -> Option<String> {
    for unit in &response.purchase_units {
        if let Some(authorizations) = &unit.payments.authorizations {
            if let Some(first_auth) = authorizations.first() {
                return Some(first_auth.id.clone());
            }
        }
    }
    None
}

impl<F, Req> TryFrom<ResponseRouterData<F, PaypalOrdersResponse, Req, PaymentsResponseData>>
    for RouterData<F, Req, PaymentsResponseData>
where
    Req: GetRequestIncrementalAuthorization,
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, PaypalOrdersResponse, Req, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let purchase_units = item
            .response
            .purchase_units
            .first()
            .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?;

        let id = get_id_based_on_intent(&item.response.intent, purchase_units)?;
        let (connector_meta, order_id) = match item.response.intent.clone() {
            PaypalPaymentIntent::Capture => (
                serde_json::json!(PaypalMeta {
                    authorize_id: None,
                    capture_id: Some(id),
                    incremental_authorization_id: None,
                    psync_flow: item.response.intent.clone(),
                    next_action: None,
                    order_id: None,
                    card_flow: None,
                }),
                ResponseId::ConnectorTransactionId(item.response.id.clone()),
            ),

            PaypalPaymentIntent::Authorize => (
                serde_json::json!(PaypalMeta {
                    authorize_id: Some(id),
                    capture_id: None,
                    incremental_authorization_id: extract_incremental_authorization_id(
                        &item.response
                    ),
                    psync_flow: item.response.intent.clone(),
                    next_action: None,
                    order_id: None,
                    card_flow: None,
                }),
                ResponseId::ConnectorTransactionId(item.response.id.clone()),
            ),

            PaypalPaymentIntent::Authenticate | PaypalPaymentIntent::Unknown => {
                Err(errors::ConnectorError::ResponseDeserializationFailed)?
            }
        };
        //payment collection will always have only one element as we only make one transaction per order.
        let payment_collection = &item
            .response
            .purchase_units
            .first()
            .ok_or(errors::ConnectorError::ResponseDeserializationFailed)?
            .payments;
        //payment collection item will either have "authorizations" field or "capture" field, not both at a time.
        let payment_collection_item = match (
            &payment_collection.authorizations,
            &payment_collection.captures,
        ) {
            (Some(authorizations), None) => authorizations.first(),
            (None, Some(captures)) => captures.first(),
            (Some(_), Some(captures)) => captures.first(),
            _ => None,
        }
        .ok_or(errors::ConnectorError::ResponseDeserializationFailed)?;
        // Derive the attempt status from the capture/authorization status rather than the
        // top-level order `status`, which PayPal may omit (e.g. a declined capture). For example a
        // `DECLINED` capture maps to `AttemptStatus::Failure` and is handled by the branch below.
        let status = payment_collection_item.status.clone();
        let status = get_payment_attempt_status(status, item.data.status);

        let connector_response = get_connector_response_with_payer_details(
            item.data.payment_method_type,
            item.response.payer.as_ref(),
        );

        if is_payment_failure(status) {
            let error_code = payment_collection_item
                .processor_response
                .as_ref()
                .and_then(|response| response.response_code.clone());

            let error_message = error_code
                .as_deref()
                .and_then(get_paypal_error_message)
                .map(|message| message.to_string());

            return Ok(Self {
                status,
                response: Err(ErrorResponse {
                    code: error_code.unwrap_or(NO_ERROR_CODE.to_string()),
                    message: error_message
                        .clone()
                        .unwrap_or(NO_ERROR_MESSAGE.to_string())
                        .to_string(),
                    reason: error_message,
                    status_code: item.http_code,
                    attempt_status: None,
                    connector_transaction_id: Some(item.response.id.clone()),
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                }),
                ..item.data
            });
        };

        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: order_id,
                redirection_data: Box::new(None),
                mandate_reference: Box::new(Some(MandateReference {
                    connector_mandate_id: match item.response.payment_source.clone() {
                        Some(paypal_source) => match paypal_source {
                            PaymentSourceItemResponse::Paypal(paypal_source) => {
                                paypal_source.attributes.and_then(|attr| attr.vault.id)
                            }
                            PaymentSourceItemResponse::Card(card) => {
                                card.attributes.and_then(|attr| attr.vault.id)
                            }
                            PaymentSourceItemResponse::Eps(_)
                            | PaymentSourceItemResponse::Ideal(_) => None,
                        },
                        None => None,
                    },
                    payment_method_id: None,
                    mandate_metadata: None,
                    connector_mandate_request_reference_id: match item
                        .response
                        .payment_source
                        .clone()
                    {
                        Some(paypal_source) => match paypal_source {
                            PaymentSourceItemResponse::Paypal(paypal_source) => paypal_source
                                .attributes
                                .and_then(|attr| attr.vault.customer.map(|cus| cus.id)),
                            PaymentSourceItemResponse::Card(_)
                            | PaymentSourceItemResponse::Eps(_)
                            | PaymentSourceItemResponse::Ideal(_) => None,
                        },
                        None => None,
                    },
                })),
                connector_metadata: Some(connector_meta),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: purchase_units
                    .invoice_id
                    .clone()
                    .or(Some(item.response.id)),
                incremental_authorization_allowed: item
                    .data
                    .request
                    .get_request_incremental_authorization(),
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            connector_response,
            connector_returned_payment_method_details: get_connector_disclosed_paypal_details(
                item.data.payment_method_type,
                item.response.payer.as_ref(),
            ),
            sender_payment_instrument_id: item
                .response
                .payer
                .and_then(|payer| payer.payer_id.map(|payer_id| payer_id.expose())),
            ..item.data
        })
    }
}

fn get_redirect_url(
    link_vec: Vec<PaypalLinks>,
) -> CustomResult<Option<Url>, errors::ConnectorError> {
    let mut link: Option<Url> = None;
    for item2 in link_vec.iter() {
        if item2.rel == "payer-action" {
            link.clone_from(&item2.href)
        }
    }
    Ok(link)
}

fn is_bcdc_pending_sync(
    connector_meta: &Option<serde_json::Value>,
    response: &PaypalRedirectResponse,
) -> bool {
    let is_bcdc = connector_meta
        .clone()
        .and_then(|meta| serde_json::from_value::<PaypalMeta>(meta).ok())
        .is_some_and(|meta| meta.card_flow == Some(PaypalCardFlow::Bcdc));
    is_bcdc
        && matches!(
            response.status,
            PaypalOrderStatus::Created
                | PaypalOrderStatus::PayerActionRequired
                | PaypalOrderStatus::Approved
        )
        && !response.links.iter().any(|link| link.rel == "payer-action")
}

impl
    ForeignTryFrom<(
        PaymentsSyncResponseRouterData<PaypalSyncResponse>,
        Option<common_enums::PaymentExperience>,
    )> for PaymentsSyncRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn foreign_try_from(
        (item, payment_experience): (
            PaymentsSyncResponseRouterData<PaypalSyncResponse>,
            Option<common_enums::PaymentExperience>,
        ),
    ) -> Result<Self, Self::Error> {
        match item.response {
            PaypalSyncResponse::PaypalOrdersSyncResponse(response) => {
                Self::try_from(ResponseRouterData {
                    response,
                    data: item.data,
                    http_code: item.http_code,
                })
            }
            // A BCDC order waiting for 3DS has no payer-action link when it is read back
            // (status CREATED, only the approve link): keep it pending, no new redirection.
            PaypalSyncResponse::PaypalRedirectSyncResponse(response)
                if is_bcdc_pending_sync(&item.data.request.connector_meta, &response) =>
            {
                // An APPROVED order is accepted but not settled yet: never reported as charged.
                let status = if response.status == PaypalOrderStatus::Approved {
                    storage_enums::AttemptStatus::AuthenticationSuccessful
                } else {
                    storage_enums::AttemptStatus::AuthenticationPending
                };
                Ok(Self {
                    status,
                    response: Ok(PaymentsResponseData::TransactionResponse {
                        resource_id: ResponseId::ConnectorTransactionId(response.id.clone()),
                        redirection_data: Box::new(None),
                        mandate_reference: Box::new(None),
                        connector_metadata: item.data.request.connector_meta.clone(),
                        network_txn_id: None,
                        network_txn_link_id: None,
                        connector_response_reference_id: Some(response.id),
                        incremental_authorization_allowed: None,
                        authentication_data: None,
                        charges: None,
                        payment_account_reference: None,
                    }),
                    ..item.data
                })
            }
            PaypalSyncResponse::PaypalRedirectSyncResponse(response) => Self::foreign_try_from((
                ResponseRouterData {
                    response,
                    data: item.data,
                    http_code: item.http_code,
                },
                payment_experience,
            )),
            PaypalSyncResponse::PaypalPaymentsSyncResponse(response) => {
                Self::try_from(ResponseRouterData {
                    response,
                    data: item.data,
                    http_code: item.http_code,
                })
            }
            PaypalSyncResponse::PaypalThreeDsSyncResponse(response) => {
                Self::try_from(ResponseRouterData {
                    response,
                    data: item.data,
                    http_code: item.http_code,
                })
            }
        }
    }
}

impl<F, T>
    ForeignTryFrom<(
        ResponseRouterData<F, PaypalRedirectResponse, T, PaymentsResponseData>,
        Option<common_enums::PaymentExperience>,
    )> for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn foreign_try_from(
        (item, payment_experience): (
            ResponseRouterData<F, PaypalRedirectResponse, T, PaymentsResponseData>,
            Option<common_enums::PaymentExperience>,
        ),
    ) -> Result<Self, Self::Error> {
        let status = get_order_status(
            item.response.clone().status,
            item.response.intent.clone(),
            item.data.status,
        );
        let link = get_redirect_url(item.response.links.clone())?;

        // For Paypal SDK flow, we need to trigger SDK client and then complete authorize
        let next_action =
            if let Some(common_enums::PaymentExperience::InvokeSdkClient) = payment_experience {
                Some(NextActionCall::CompleteAuthorize)
            } else {
                None
            };
        let connector_meta = serde_json::json!(PaypalMeta {
            authorize_id: None,
            capture_id: None,
            incremental_authorization_id: None,
            psync_flow: item.response.intent,
            next_action,
            order_id: None,
            card_flow: None,
        });
        let purchase_units = item.response.purchase_units.first();
        let connector_response = get_connector_response_with_payer_details(
            item.data.payment_method_type,
            item.response.payer.as_ref(),
        );
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(item.response.id.clone()),
                redirection_data: Box::new(Some(RedirectForm::from((
                    link.ok_or(errors::ConnectorError::ResponseDeserializationFailed)?,
                    Method::Get,
                )))),
                mandate_reference: Box::new(None),
                connector_metadata: Some(connector_meta),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: Some(
                    purchase_units.map_or(item.response.id, |item| item.invoice_id.clone()),
                ),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            connector_response,
            sender_payment_instrument_id: item
                .response
                .payer
                .and_then(|payer| payer.payer_id.map(|payer_id| payer_id.expose())),
            ..item.data
        })
    }
}

impl
    TryFrom<
        ResponseRouterData<
            Authorize,
            PaypalRedirectResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    > for PaymentsAuthorizeRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            Authorize,
            PaypalRedirectResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let status = get_order_status(
            item.response.clone().status,
            item.response.intent.clone(),
            item.data.status,
        );
        let link = get_redirect_url(item.response.links.clone())?;

        let connector_meta = serde_json::json!(PaypalMeta {
            authorize_id: None,
            capture_id: None,
            incremental_authorization_id: None,
            psync_flow: item.response.intent,
            next_action: None,
            order_id: None,
            card_flow: None,
        });
        let purchase_units = item.response.purchase_units.first();
        let connector_response = get_connector_response_with_payer_details(
            item.data.payment_method_type,
            item.response.payer.as_ref(),
        );
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(item.response.id.clone()),
                redirection_data: Box::new(Some(RedirectForm::from((
                    link.ok_or(errors::ConnectorError::ResponseDeserializationFailed)?,
                    Method::Get,
                )))),
                mandate_reference: Box::new(None),
                connector_metadata: Some(connector_meta),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: Some(
                    purchase_units.map_or(item.response.id, |item| item.invoice_id.clone()),
                ),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            connector_response,
            ..item.data
        })
    }
}

impl
    TryFrom<
        ResponseRouterData<
            PostSessionTokens,
            PaypalRedirectResponse,
            PaymentsPostSessionTokensData,
            PaymentsResponseData,
        >,
    > for PaymentsPostSessionTokensRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<
            PostSessionTokens,
            PaypalRedirectResponse,
            PaymentsPostSessionTokensData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let status = get_order_status(
            item.response.clone().status,
            item.response.intent.clone(),
            item.data.status,
        );

        // For Paypal SDK flow, we need to trigger SDK client and then Confirm
        let next_action = Some(NextActionCall::Confirm);

        let connector_meta = serde_json::json!(PaypalMeta {
            authorize_id: None,
            capture_id: None,
            incremental_authorization_id: None,
            psync_flow: item.response.intent,
            next_action,
            order_id: Some(item.response.id.clone()),
            card_flow: None,
        });

        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::NoResponseId,
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: Some(connector_meta),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..item.data
        })
    }
}

impl TryFrom<PaymentsSyncResponseRouterData<PaypalThreeDsSyncResponse>> for PaymentsSyncRouterData {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PaymentsSyncResponseRouterData<PaypalThreeDsSyncResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            // status is hardcoded because this try_from will only be reached in card 3ds before the completion of complete authorize flow.
            // also force sync won't be hit in terminal status thus leaving us with only one status to get here.
            status: storage_enums::AttemptStatus::AuthenticationPending,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(item.response.id),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..item.data
        })
    }
}

impl TryFrom<PaymentsResponseRouterData<PaypalThreeDsResponse>> for PaymentsAuthorizeRouterData {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PaymentsResponseRouterData<PaypalThreeDsResponse>,
    ) -> Result<Self, Self::Error> {
        let connector_meta = serde_json::json!(PaypalMeta {
            authorize_id: None,
            capture_id: None,
            incremental_authorization_id: None,
            psync_flow: PaypalPaymentIntent::Authenticate, // when there is no capture or auth id present
            next_action: None,
            order_id: None,
            card_flow: None,
        });

        let status = get_order_status(
            item.response.clone().status,
            PaypalPaymentIntent::Authenticate,
            item.data.status,
        );
        let link = get_redirect_url(item.response.links.clone())?;

        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(item.response.id),
                redirection_data: Box::new(Some(paypal_threeds_link((
                    link,
                    item.data.request.complete_authorize_url.clone(),
                ))?)),
                mandate_reference: Box::new(None),
                connector_metadata: Some(connector_meta),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: None,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..item.data
        })
    }
}

fn paypal_threeds_link(
    (redirect_url, complete_auth_url): (Option<Url>, Option<Secret<String>>),
) -> CustomResult<RedirectForm, errors::ConnectorError> {
    let mut redirect_url =
        redirect_url.ok_or(errors::ConnectorError::ResponseDeserializationFailed)?;
    let complete_auth_url =
        complete_auth_url.ok_or(errors::ConnectorError::MissingRequiredField {
            field_name: "complete_authorize_url".into(),
        })?;
    let mut form_fields = std::collections::HashMap::from_iter(
        redirect_url
            .query_pairs()
            .map(|(key, value)| (key.to_string(), value.to_string().into())),
    );

    // paypal requires return url to be passed as a field along with payer_action_url
    form_fields.insert(String::from("redirect_uri"), complete_auth_url);

    // Do not include query params in the endpoint
    redirect_url.set_query(None);

    Ok(RedirectForm::Form {
        endpoint: redirect_url.to_string().into(),
        method: Method::Get,
        form_fields,
    })
}

impl<F, T> TryFrom<ResponseRouterData<F, PaypalPaymentsSyncResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, PaypalPaymentsSyncResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let prev_status = item.data.status;
        Ok(Self {
            status: get_payment_attempt_status(item.response.status, prev_status),
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.response
                        .supplementary_data
                        .related_ids
                        .order_id
                        .clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: item
                    .response
                    .invoice_id
                    .clone()
                    .or(Some(item.response.supplementary_data.related_ids.order_id)),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            connector_response: get_connector_response_with_payer_details(
                item.data.payment_method_type,
                item.response.payer.as_ref(),
            ),
            connector_returned_payment_method_details: get_connector_disclosed_paypal_details(
                item.data.payment_method_type,
                item.response.payer.as_ref(),
            ),
            sender_payment_instrument_id: item
                .response
                .payer
                .and_then(|payer| payer.payer_id.map(|payer_id| payer_id.expose())),
            ..item.data
        })
    }
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
pub struct PaypalFulfillRequest {
    sender_batch_header: PayoutBatchHeader,
    items: Vec<PaypalPayoutItem>,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
pub struct PayoutBatchHeader {
    sender_batch_id: String,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
pub struct PaypalPayoutItem {
    amount: PayoutAmount,
    note: Option<String>,
    notification_language: String,
    #[serde(flatten)]
    payout_method_data: PaypalPayoutMethodData,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
pub struct PaypalPayoutMethodData {
    recipient_type: PayoutRecipientType,
    recipient_wallet: PayoutWalletType,
    receiver: PaypalPayoutDataType,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PayoutRecipientType {
    Email,
    PaypalId,
    Phone,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PayoutWalletType {
    Paypal,
    Venmo,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum PaypalPayoutDataType {
    EmailType(Email),
    OtherType(Secret<String>),
}

#[cfg(feature = "payouts")]
#[derive(Debug, Serialize)]
pub struct PayoutAmount {
    value: StringMajorUnit,
    currency: storage_enums::Currency,
}

#[cfg(feature = "payouts")]
impl TryFrom<&PaypalRouterData<&PayoutsRouterData<PoFulfill>>> for PaypalFulfillRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PayoutsRouterData<PoFulfill>>,
    ) -> Result<Self, Self::Error> {
        let item_data = PaypalPayoutItem::try_from(item)?;
        Ok(Self {
            sender_batch_header: PayoutBatchHeader {
                sender_batch_id: item.router_data.connector_request_reference_id.to_owned(),
            },
            items: vec![item_data],
        })
    }
}

#[cfg(feature = "payouts")]
impl TryFrom<&PaypalRouterData<&PayoutsRouterData<PoFulfill>>> for PaypalPayoutItem {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &PaypalRouterData<&PayoutsRouterData<PoFulfill>>,
    ) -> Result<Self, Self::Error> {
        let amount = PayoutAmount {
            value: item.amount.clone(),
            currency: item.router_data.request.destination_currency,
        };

        let payout_method_data = match item.router_data.get_payout_method_data()? {
            PayoutMethodData::Wallet(wallet_data) => match wallet_data {
                WalletPayout::Paypal(data) => {
                    let (recipient_type, receiver) =
                        match (data.email, data.telephone_number, data.paypal_id) {
                            (Some(email), _, _) => (
                                PayoutRecipientType::Email,
                                PaypalPayoutDataType::EmailType(email),
                            ),
                            (_, Some(phone), _) => (
                                PayoutRecipientType::Phone,
                                PaypalPayoutDataType::OtherType(phone),
                            ),
                            (_, _, Some(paypal_id)) => (
                                PayoutRecipientType::PaypalId,
                                PaypalPayoutDataType::OtherType(paypal_id),
                            ),
                            _ => Err(errors::ConnectorError::MissingRequiredField {
                                field_name: "receiver_data".into(),
                            })?,
                        };

                    PaypalPayoutMethodData {
                        recipient_type,
                        recipient_wallet: PayoutWalletType::Paypal,
                        receiver,
                    }
                }
                WalletPayout::Venmo(data) => {
                    let receiver = PaypalPayoutDataType::OtherType(data.telephone_number.ok_or(
                        errors::ConnectorError::MissingRequiredField {
                            field_name: "telephone_number".into(),
                        },
                    )?);
                    PaypalPayoutMethodData {
                        recipient_type: PayoutRecipientType::Phone,
                        recipient_wallet: PayoutWalletType::Venmo,
                        receiver,
                    }
                }
                WalletPayout::ApplePayDecrypt(_) => Err(errors::ConnectorError::NotSupported {
                    message: "ApplePayDecrypt PayoutMethodType is not supported".to_string(),
                    connector: "Paypal".into(),
                })?,
                WalletPayout::GooglePayDecrypt(_) => Err(errors::ConnectorError::NotSupported {
                    message: "GooglePayDecrypt PayoutMethodType is not supported".to_string(),
                    connector: "Paypal".into(),
                })?,
                WalletPayout::Mifinity(_) => Err(errors::ConnectorError::NotSupported {
                    message: "MiFinity PayoutMethodType is not supported".to_string(),
                    connector: "Paypal".into(),
                })?,
            },
            _ => Err(errors::ConnectorError::NotSupported {
                message: "PayoutMethodType is not supported".to_string(),
                connector: "Paypal".into(),
            })?,
        };

        Ok(Self {
            amount,
            payout_method_data,
            note: item.router_data.description.to_owned(),
            notification_language: constants::DEFAULT_NOTIFICATION_SCRIPT_LANGUAGE.to_string(),
        })
    }
}

#[cfg(feature = "payouts")]
#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalFulfillResponse {
    batch_header: PaypalBatchResponse,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalBatchResponse {
    pub payout_batch_id: String,
    pub batch_status: PaypalFulfillStatus,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalPayoutSyncResponse {
    batch_header: PaypalSyncBatchResponse,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalSyncBatchResponse {
    pub payout_batch_id: Option<String>,
    pub sender_batch_id: Option<String>,
    pub batch_status: PaypalFulfillStatus,
}

#[cfg(feature = "payouts")]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalFulfillStatus {
    Denied,
    Pending,
    Processing,
    Success,
    Cancelled,
    Failed,
    Refunded,
    Returned,
    #[serde(other)]
    Unknown,
}

#[cfg(feature = "payouts")]
pub(crate) fn get_payout_status(
    status: PaypalFulfillStatus,
) -> Option<storage_enums::PayoutStatus> {
    match status {
        PaypalFulfillStatus::Success => Some(storage_enums::PayoutStatus::Success),
        PaypalFulfillStatus::Denied | PaypalFulfillStatus::Failed => {
            Some(storage_enums::PayoutStatus::Failed)
        }
        PaypalFulfillStatus::Cancelled => Some(storage_enums::PayoutStatus::Cancelled),
        PaypalFulfillStatus::Pending | PaypalFulfillStatus::Processing => {
            Some(storage_enums::PayoutStatus::Pending)
        }
        PaypalFulfillStatus::Refunded | PaypalFulfillStatus::Returned => {
            Some(storage_enums::PayoutStatus::Reversed)
        }
        PaypalFulfillStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal payout status received; retaining previous payout status"
            );
            None
        }
    }
}

#[cfg(feature = "payouts")]
impl<F> TryFrom<PayoutsResponseRouterData<F, PaypalFulfillResponse>> for PayoutsRouterData<F> {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PayoutsResponseRouterData<F, PaypalFulfillResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(PayoutsResponseData {
                status: get_payout_status(item.response.batch_header.batch_status),
                connector_payout_id: Some(item.response.batch_header.payout_batch_id),
                payout_eligible: None,
                should_add_next_step_to_process_tracker: false,
                error_code: None,
                error_message: None,
                payout_connector_metadata: None,
                connector_eligibility_reference_id: None,
            }),
            ..item.data
        })
    }
}

#[cfg(feature = "payouts")]
impl<F> TryFrom<PayoutsResponseRouterData<F, PaypalPayoutSyncResponse>> for PayoutsRouterData<F> {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PayoutsResponseRouterData<F, PaypalPayoutSyncResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(PayoutsResponseData {
                status: get_payout_status(item.response.batch_header.batch_status),
                connector_payout_id: item.response.batch_header.payout_batch_id,
                payout_eligible: None,
                should_add_next_step_to_process_tracker: false,
                error_code: None,
                error_message: None,
                payout_connector_metadata: None,
                connector_eligibility_reference_id: None,
            }),
            ..item.data
        })
    }
}

#[cfg(feature = "payouts")]
impl TryFrom<PaypalBatchPayoutWebhooks> for PaypalPayoutSyncResponse {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(webhook_body: PaypalBatchPayoutWebhooks) -> Result<Self, Self::Error> {
        Ok(Self {
            batch_header: PaypalSyncBatchResponse {
                payout_batch_id: Some(webhook_body.batch_header.payout_batch_id),
                sender_batch_id: None,
                batch_status: webhook_body.batch_header.batch_status,
            },
        })
    }
}

#[cfg(feature = "payouts")]
impl TryFrom<(PaypalItemPayoutWebhooks, PaypalWebhookEventType)> for PaypalPayoutSyncResponse {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (webhook_body, webhook_event): (PaypalItemPayoutWebhooks, PaypalWebhookEventType),
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            batch_header: PaypalSyncBatchResponse {
                payout_batch_id: None,
                sender_batch_id: Some(webhook_body.sender_batch_id),
                batch_status: PaypalFulfillStatus::try_from(webhook_event)
                    .attach_printable("Could not find suitable webhook event")?,
            },
        })
    }
}

#[derive(Debug, Serialize)]
pub struct PaypalPaymentsCaptureRequest {
    amount: OrderAmount,
    final_capture: bool,
}

impl TryFrom<&PaypalRouterData<&PaymentsCaptureRouterData>> for PaypalPaymentsCaptureRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaypalRouterData<&PaymentsCaptureRouterData>) -> Result<Self, Self::Error> {
        let amount = OrderAmount {
            currency_code: item.router_data.request.currency,
            value: item.amount.clone(),
        };
        Ok(Self {
            amount,
            final_capture: true,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalPaymentStatus {
    Created,
    Captured,
    Completed,
    Declined,
    Voided,
    Failed,
    Pending,
    Denied,
    Expired,
    PartiallyCaptured,
    Refunded,
    /// Capture status after a partial refund; the order itself stays COMPLETED.
    PartiallyRefunded,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PaypalCaptureResponse {
    id: String,
    status: PaypalPaymentStatus,
    amount: Option<OrderAmount>,
    invoice_id: Option<String>,
    final_capture: Option<bool>,
    payment_source: Option<PaymentSourceItemResponse>,
    payer: Option<Payer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payer {
    payer_id: Option<Secret<String>>,
    email_address: Option<Email>,
}

impl Payer {
    fn get_wallet_additional_data(&self) -> Option<AdditionalPaymentMethodConnectorResponse> {
        match (self.email_address.clone(), self.payer_id.clone()) {
            (None, None) => None,
            (email, payer_id) => {
                Some(AdditionalPaymentMethodConnectorResponse::Paypal { email, payer_id })
            }
        }
    }
}

/// Discloses PayPal wallet details for the shared payment-method response update.
fn get_connector_disclosed_paypal_details(
    payment_method_type: Option<common_enums::PaymentMethodType>,
    payer: Option<&Payer>,
) -> Option<PaymentMethodData> {
    match (payment_method_type, payer) {
        (Some(common_enums::PaymentMethodType::Paypal), Some(payer))
            if payer.email_address.is_some() || payer.payer_id.is_some() =>
        {
            Some(PaymentMethodData::Wallet(WalletData::PaypalRedirect(
                hyperswitch_domain_models::payment_method_data::PaypalRedirection {
                    email: payer.email_address.clone(),
                    payer_id: payer.payer_id.clone(),
                },
            )))
        }
        _ => None,
    }
}

/// Builds the connector response with the payer details received from PayPal.
/// Reads email and the PayPal identifier only from `payer.email_address` and `payer.payer_id`.
/// This should only be populated for paypal wallet payments (PaypalRedirect and PaypalSdk
/// flows, both of which use `PaymentMethodType::Paypal`), and not for payments processed
/// via paypal as a card processor.
fn get_connector_response_with_payer_details(
    payment_method_type: Option<common_enums::PaymentMethodType>,
    payer: Option<&Payer>,
) -> Option<ConnectorResponseData> {
    match payment_method_type {
        Some(common_enums::PaymentMethodType::Paypal) => payer
            .and_then(|payer| payer.get_wallet_additional_data())
            .map(ConnectorResponseData::with_additional_payment_method_data),
        _ => None,
    }
}

fn get_payment_attempt_status(
    item: PaypalPaymentStatus,
    prev_status: storage_enums::AttemptStatus,
) -> storage_enums::AttemptStatus {
    match item {
        PaypalPaymentStatus::Created => storage_enums::AttemptStatus::Authorized,
        PaypalPaymentStatus::Completed
        | PaypalPaymentStatus::Captured
        | PaypalPaymentStatus::Refunded
        | PaypalPaymentStatus::PartiallyRefunded => storage_enums::AttemptStatus::Charged,
        PaypalPaymentStatus::Declined => storage_enums::AttemptStatus::Failure,
        PaypalPaymentStatus::Failed => storage_enums::AttemptStatus::CaptureFailed,
        PaypalPaymentStatus::Pending => storage_enums::AttemptStatus::Pending,
        PaypalPaymentStatus::Denied | PaypalPaymentStatus::Expired => {
            storage_enums::AttemptStatus::Failure
        }
        PaypalPaymentStatus::PartiallyCaptured => storage_enums::AttemptStatus::PartialCharged,
        PaypalPaymentStatus::Voided => storage_enums::AttemptStatus::Voided,
        PaypalPaymentStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal payment status received; retaining previous status {:?}",
                prev_status
            );
            prev_status
        }
    }
}

impl TryFrom<PaymentsCaptureResponseRouterData<PaypalCaptureResponse>>
    for PaymentsCaptureRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: PaymentsCaptureResponseRouterData<PaypalCaptureResponse>,
    ) -> Result<Self, Self::Error> {
        let status = get_payment_attempt_status(item.response.status, item.data.status);
        let amount_captured = match status {
            storage_enums::AttemptStatus::Pending
            | storage_enums::AttemptStatus::Authorized
            | storage_enums::AttemptStatus::Failure
            | storage_enums::AttemptStatus::RouterDeclined
            | storage_enums::AttemptStatus::AuthenticationFailed
            | storage_enums::AttemptStatus::CaptureFailed
            | storage_enums::AttemptStatus::Started
            | storage_enums::AttemptStatus::AuthenticationPending
            | storage_enums::AttemptStatus::AuthenticationSuccessful
            | storage_enums::AttemptStatus::AuthorizationFailed
            | storage_enums::AttemptStatus::Authorizing
            | storage_enums::AttemptStatus::VoidInitiated
            | storage_enums::AttemptStatus::CodInitiated
            | storage_enums::AttemptStatus::CaptureInitiated
            | storage_enums::AttemptStatus::VoidFailed
            | storage_enums::AttemptStatus::AutoRefunded
            | storage_enums::AttemptStatus::Unresolved
            | storage_enums::AttemptStatus::PaymentMethodAwaited
            | storage_enums::AttemptStatus::ConfirmationAwaited
            | storage_enums::AttemptStatus::DeviceDataCollectionPending
            | storage_enums::AttemptStatus::Voided
            | storage_enums::AttemptStatus::VoidedPostCharge
            | storage_enums::AttemptStatus::Expired
            | storage_enums::AttemptStatus::PartiallyAuthorized
            | storage_enums::AttemptStatus::CaptureReview => 0,
            storage_enums::AttemptStatus::Charged
            | storage_enums::AttemptStatus::PartialCharged
            | storage_enums::AttemptStatus::PartialChargedAndChargeable
            | storage_enums::AttemptStatus::IntegrityFailure => item.data.request.amount_to_capture,
        };
        let connector_payment_id: PaypalMeta =
            to_connector_meta(item.data.request.connector_meta.clone())?;
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(
                    item.data.request.connector_transaction_id.clone(),
                ),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: Some(serde_json::json!(PaypalMeta {
                    authorize_id: connector_payment_id.authorize_id,
                    capture_id: Some(item.response.id.clone()),
                    incremental_authorization_id: None,
                    psync_flow: PaypalPaymentIntent::Capture,
                    next_action: None,
                    order_id: None,
                    card_flow: None,
                })),
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: item
                    .response
                    .invoice_id
                    .or(Some(item.response.id)),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            connector_response: get_connector_response_with_payer_details(
                item.data.payment_method_type,
                item.response.payer.as_ref(),
            ),
            amount_captured: Some(amount_captured),
            ..item.data
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalCancelStatus {
    Voided,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct PaypalPaymentsCancelResponse {
    id: String,
    status: PaypalCancelStatus,
    amount: Option<OrderAmount>,
    invoice_id: Option<String>,
}

impl<F, T> TryFrom<ResponseRouterData<F, PaypalPaymentsCancelResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<F, PaypalPaymentsCancelResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        let prev_status = item.data.status;
        let status = match item.response.status {
            PaypalCancelStatus::Voided => storage_enums::AttemptStatus::Voided,
            PaypalCancelStatus::Unknown => {
                router_env::logger::warn!(
                    "Unknown paypal cancel status received; retaining previous status {:?}",
                    prev_status
                );
                prev_status
            }
        };
        Ok(Self {
            status,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(item.response.id.clone()),
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id: item
                    .response
                    .invoice_id
                    .or(Some(item.response.id)),
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..item.data
        })
    }
}

#[derive(Default, Debug, Serialize)]
pub struct PaypalRefundRequest {
    pub amount: OrderAmount,
}

impl<F> TryFrom<&PaypalRouterData<&RefundsRouterData<F>>> for PaypalRefundRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &PaypalRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: OrderAmount {
                currency_code: item.router_data.request.currency,
                value: item.amount.clone(),
            },
        })
    }
}

#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "UPPERCASE")]
pub enum RefundStatus {
    Completed,
    Failed,
    Cancelled,
    Pending,
    #[serde(other)]
    Unknown,
}

fn get_refund_status(
    item: RefundStatus,
    prev_status: storage_enums::RefundStatus,
) -> storage_enums::RefundStatus {
    match item {
        RefundStatus::Completed => storage_enums::RefundStatus::Success,
        RefundStatus::Failed | RefundStatus::Cancelled => storage_enums::RefundStatus::Failure,
        RefundStatus::Pending => storage_enums::RefundStatus::Pending,
        RefundStatus::Unknown => {
            router_env::logger::warn!(
                "Unknown paypal refund status received; retaining previous status {:?}",
                prev_status
            );
            prev_status
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RefundResponse {
    id: String,
    status: RefundStatus,
    amount: Option<OrderAmount>,
}

impl TryFrom<RefundsResponseRouterData<Execute, RefundResponse>> for RefundsRouterData<Execute> {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<Execute, RefundResponse>,
    ) -> Result<Self, Self::Error> {
        let prev_refund_status = item.data.request.refund_status;
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id,
                refund_status: get_refund_status(item.response.status, prev_refund_status),
            }),
            ..item.data
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RefundSyncResponse {
    id: String,
    status: RefundStatus,
}

impl TryFrom<RefundsResponseRouterData<RSync, RefundSyncResponse>> for RefundsRouterData<RSync> {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: RefundsResponseRouterData<RSync, RefundSyncResponse>,
    ) -> Result<Self, Self::Error> {
        let prev_refund_status = item.data.request.refund_status;
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id,
                refund_status: get_refund_status(item.response.status, prev_refund_status),
            }),
            ..item.data
        })
    }
}

#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OrderErrorDetails {
    pub issue: String,
    pub description: String,
    pub value: Option<String>,
    pub field: Option<String>,
}

#[derive(Default, Debug, Serialize, Deserialize, PartialEq)]
pub struct PaypalOrderErrorResponse {
    pub name: Option<String>,
    pub message: String,
    pub debug_id: Option<String>,
    pub details: Option<Vec<OrderErrorDetails>>,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ErrorDetails {
    pub issue: String,
    pub description: Option<String>,
}

#[derive(Default, Debug, Serialize, Deserialize, PartialEq)]
pub struct PaypalPaymentErrorResponse {
    pub name: Option<String>,
    pub message: String,
    pub debug_id: Option<String>,
    pub details: Option<Vec<ErrorDetails>>,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalAccessTokenErrorResponse {
    pub error: String,
    pub error_description: String,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalWebhooksBody {
    pub event_type: PaypalWebhookEventType,
    pub resource: PaypalResource,
}

#[derive(Clone, Deserialize, Debug, strum::Display, Serialize)]
pub enum PaypalWebhookEventType {
    #[serde(rename = "PAYMENT.AUTHORIZATION.CREATED")]
    PaymentAuthorizationCreated,
    #[serde(rename = "PAYMENT.AUTHORIZATION.VOIDED")]
    PaymentAuthorizationVoided,
    #[serde(rename = "PAYMENT.CAPTURE.DECLINED")]
    PaymentCaptureDeclined,
    #[serde(rename = "PAYMENT.CAPTURE.COMPLETED")]
    PaymentCaptureCompleted,
    #[serde(rename = "PAYMENT.CAPTURE.PENDING")]
    PaymentCapturePending,
    #[serde(rename = "PAYMENT.CAPTURE.REFUNDED")]
    PaymentCaptureRefunded,
    #[serde(rename = "CHECKOUT.ORDER.APPROVED")]
    CheckoutOrderApproved,
    #[serde(rename = "CHECKOUT.ORDER.COMPLETED")]
    CheckoutOrderCompleted,
    #[serde(rename = "CHECKOUT.ORDER.PROCESSED")]
    CheckoutOrderProcessed,
    #[serde(rename = "CUSTOMER.DISPUTE.CREATED")]
    CustomerDisputeCreated,
    #[serde(rename = "CUSTOMER.DISPUTE.RESOLVED")]
    CustomerDisputeResolved,
    #[serde(rename = "CUSTOMER.DISPUTE.UPDATED")]
    CustomerDisputedUpdated,
    #[serde(rename = "RISK.DISPUTE.CREATED")]
    RiskDisputeCreated,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTSBATCH.SUCCESS")]
    PayoutsBatchSuccess,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTSBATCH.PROCESSING")]
    PayoutsBatchProcessing,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTSBATCH.DENIED")]
    PayoutsBatchDenied,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.SUCCEEDED")]
    PayoutsItemSuccess,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.FAILED")]
    PayoutsItemFailed,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.BLOCKED")]
    PayoutsItemBlocked,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.CANCELED")]
    PayoutsItemCanceled,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.DENIED")]
    PayoutsItemDenied,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.HELD")]
    PayoutsItemHeld,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.REFUNDED")]
    PayoutsItemRefunded,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.RETURNED")]
    PayoutsItemReturned,
    #[cfg(feature = "payouts")]
    #[serde(rename = "PAYMENT.PAYOUTS-ITEM.UNCLAIMED")]
    PayoutsItemUnclaimed,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize, Debug, Serialize)]
#[serde(untagged)]
pub enum PaypalResource {
    PaypalCardWebhooks(Box<PaypalCardWebhooks>),
    PaypalRedirectsWebhooks(Box<PaypalRedirectsWebhooks>),
    PaypalRefundWebhooks(Box<PaypalRefundWebhooks>),
    PaypalDisputeWebhooks(Box<PaypalDisputeWebhooks>),
    #[cfg(feature = "payouts")]
    PaypalBatchPayoutWebhooks(Box<PaypalBatchPayoutWebhooks>),
    #[cfg(feature = "payouts")]
    PaypalItemPayoutWebhooks(Box<PaypalItemPayoutWebhooks>),
}

#[cfg(feature = "payouts")]
#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalBatchPayoutWebhooks {
    pub batch_header: PaypalBatchResponse,
}

#[cfg(feature = "payouts")]
#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalItemPayoutWebhooks {
    pub sender_batch_id: String,
    pub transaction_status: PaypalFulfillStatus,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalDisputeWebhooks {
    pub dispute_id: String,
    pub disputed_transactions: Vec<DisputeTransaction>,
    pub dispute_amount: OrderAmount,
    pub dispute_outcome: Option<DisputeOutcome>,
    pub dispute_life_cycle_stage: DisputeLifeCycleStage,
    pub status: DisputeStatus,
    pub reason: Option<String>,
    pub external_reason_code: Option<String>,
    #[serde(default, with = "common_utils::custom_serde::iso8601::option")]
    pub seller_response_due_date: Option<PrimitiveDateTime>,
    #[serde(default, with = "common_utils::custom_serde::iso8601::option")]
    pub update_time: Option<PrimitiveDateTime>,
    #[serde(default, with = "common_utils::custom_serde::iso8601::option")]
    pub create_time: Option<PrimitiveDateTime>,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct DisputeTransaction {
    pub seller_transaction_id: String,
    /// The purchase unit's `invoice_id`, which Hyperswitch sets to the attempt's
    /// `connector_request_reference_id` when it creates the order.
    ///
    /// The dispute webhook resolves it as a `PaymentAttemptId`, which assumes the default
    /// request reference (the attempt id): with `payment_id_as_connector_request_id` it
    /// would not resolve and the webhook falls into the error path. Orders created outside
    /// Hyperswitch never matched a payment anyway.
    #[serde(default)]
    pub invoice_number: Option<String>,
}

#[derive(Clone, Deserialize, Debug, strum::Display, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisputeLifeCycleStage {
    Inquiry,
    Chargeback,
    PreArbitration,
    Arbitration,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize, Debug, strum::Display, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DisputeStatus {
    Open,
    WaitingForBuyerResponse,
    WaitingForSellerResponse,
    UnderReview,
    Resolved,
    Other,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct DisputeOutcome {
    /// Optional in PayPal's `dispute_outcome` definition, so a resolved dispute without it
    /// still parses (and is not processed, see [`PaypalDisputeEventResource::resolved_event`]).
    #[serde(default)]
    pub outcome_code: Option<OutcomeCode>,
}

#[derive(Deserialize, Debug, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutcomeCode {
    ResolvedBuyerFavour,
    ResolvedSellerFavour,
    ResolvedWithPayout,
    CanceledByBuyer,
    // `rename_all` would turn these all-caps names into `A_C_C_E_P_T_E_D` and so on, which
    // PayPal never sends.
    #[serde(rename = "ACCEPTED")]
    ACCEPTED,
    #[serde(rename = "DENIED")]
    DENIED,
    #[serde(rename = "NONE")]
    NONE,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalRefundWebhooks {
    pub id: String,
    pub amount: OrderAmount,
    pub seller_payable_breakdown: PaypalSellerPayableBreakdown,
    /// PayPal copies the `invoice_id` of the refunded capture into the refund, also for a refund
    /// made on the PayPal dashboard. Hyperswitch sets it to the attempt's
    /// `connector_request_reference_id` when it creates the order.
    #[serde(default)]
    pub invoice_id: Option<String>,
}

impl PaypalRefundWebhooks {
    /// The Hyperswitch attempt that created the refunded order, when the refund's `invoice_id`
    /// is one: the refund resource links the capture only (`links[rel=up]`), never the order id
    /// Hyperswitch stores, so this is the only way to reach the parent payment.
    ///
    /// Only an invoice id shaped like an attempt id (`<payment id>_<attempt number>`, the default
    /// request reference) qualifies. An order created outside Hyperswitch's order request (e.g.
    /// by a client-side SDK button) carries the merchant's own invoice id, and a merchant with
    /// `payment_id_as_connector_request_id` sends the bare payment id: neither resolves as an
    /// attempt id, so their refunds keep the refund-id routing, which still finds a refund
    /// Hyperswitch made.
    pub fn parent_attempt_id(&self) -> Option<String> {
        self.invoice_id
            .clone()
            .filter(|invoice_id| is_attempt_id_shaped(invoice_id))
    }
}

/// Whether `reference` has the shape of a Hyperswitch attempt id, `<payment id>_<attempt
/// number>` (e.g. `pay_0e5ZlR73kFaoVVOKTb40_1`).
fn is_attempt_id_shaped(reference: &str) -> bool {
    reference
        .rsplit_once('_')
        .is_some_and(|(payment_id, attempt_number)| {
            !payment_id.is_empty()
                && !attempt_number.is_empty()
                && attempt_number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

impl PaypalWebhooksBody {
    /// The attempt a `PAYMENT.CAPTURE.REFUNDED` webhook is routed to, see
    /// [`PaypalRefundWebhooks::parent_attempt_id`]. Any other event keeps its routing.
    pub fn refund_parent_attempt_id(&self) -> Option<String> {
        match (&self.event_type, &self.resource) {
            (
                PaypalWebhookEventType::PaymentCaptureRefunded,
                PaypalResource::PaypalRefundWebhooks(refund),
            ) => refund.parent_attempt_id(),
            _ => None,
        }
    }
}

/// [`PaypalWebhooksBody::refund_parent_attempt_id`] of a raw webhook body, `None` when it does
/// not parse.
///
/// Such a webhook is routed to a sync of the parent payment and must reach core as UNVERIFIED:
/// a verified payments webhook is consumed as the payment sync response (`HandleResponse`), but
/// this body is a refund, not an order, and carries no refund list. Unverified, core runs a live
/// payment sync instead, whose orders response reports every refund of the order (see
/// `Connector::syncs_refunds_and_disputes_on_payment_sync`).
pub fn refund_webhook_parent_attempt_id(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<PaypalWebhooksBody>(body)
        .ok()?
        .refund_parent_attempt_id()
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalSellerPayableBreakdown {
    pub total_refunded_amount: OrderAmount,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalCardWebhooks {
    pub supplementary_data: PaypalSupplementaryData,
    pub amount: OrderAmount,
    pub invoice_id: Option<String>,
    pub payer: Option<Payer>,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalRedirectsWebhooks {
    pub purchase_units: Vec<PurchaseUnitItem>,
    pub links: Vec<PaypalLinks>,
    pub id: String,
    pub intent: PaypalPaymentIntent,
    pub payer: Option<Payer>,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalWebhooksPurchaseUnits {
    pub reference_id: String,
    pub amount: OrderAmount,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalSupplementaryData {
    pub related_ids: PaypalRelatedIds,
}
#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalRelatedIds {
    pub order_id: String,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct PaypalWebooksEventType {
    pub event_type: PaypalWebhookEventType,
}

/// A dispute webhook as far as its event type needs it. PayPal sends the dispute as the
/// `resource`, so its status is `resource.status` and a resolved dispute's outcome is
/// `resource.dispute_outcome.outcome_code`. The other dispute fields are not required here:
/// `get_dispute_details` validates them.
#[derive(Deserialize, Debug)]
pub struct PaypalDisputeEventBody {
    pub resource: PaypalDisputeEventResource,
}

#[derive(Deserialize, Debug)]
pub struct PaypalDisputeEventResource {
    #[serde(default)]
    pub status: Option<DisputeStatus>,
    #[serde(default)]
    pub dispute_outcome: Option<DisputeOutcome>,
}

impl PaypalDisputeEventResource {
    /// The event of a resolved dispute, by its outcome code. Without an outcome there is no
    /// won/lost to record, so the webhook is acknowledged and not processed.
    pub fn resolved_event(self) -> IncomingWebhookEvent {
        self.dispute_outcome
            .and_then(|outcome| outcome.outcome_code)
            .map_or(
                IncomingWebhookEvent::EventNotSupported,
                IncomingWebhookEvent::from,
            )
    }

    /// The event of a `CUSTOMER.DISPUTE.UPDATED` webhook, by the dispute's status
    /// (https://developer.paypal.com/docs/api/customer-disputes/v1/, `status`).
    ///
    /// Every status before `RESOLVED` is an open dispute. `UNDER_REVIEW` is not mapped to
    /// challenged on purpose: PayPal moves a dispute from `UNDER_REVIEW` back to
    /// `WAITING_FOR_SELLER_RESPONSE` or `WAITING_FOR_BUYER_RESPONSE` when it asks for more
    /// evidence (see the `require-evidence` endpoint in the same reference), and core rejects
    /// challenged -> opened within a stage, which would fail that webhook on every retry. The
    /// PayPal status is still recorded as the dispute's `connector_status`.
    pub fn updated_event(self) -> IncomingWebhookEvent {
        match self.status {
            Some(
                DisputeStatus::Open
                | DisputeStatus::WaitingForBuyerResponse
                | DisputeStatus::WaitingForSellerResponse
                | DisputeStatus::UnderReview
                | DisputeStatus::Other,
            ) => IncomingWebhookEvent::DisputeOpened,
            Some(DisputeStatus::Resolved) => self.resolved_event(),
            Some(DisputeStatus::Unknown) | None => IncomingWebhookEvent::EventNotSupported,
        }
    }
}

pub(crate) fn get_payapl_webhooks_event(
    event: PaypalWebhookEventType,
    dispute: Option<PaypalDisputeEventResource>,
) -> IncomingWebhookEvent {
    match event {
        PaypalWebhookEventType::PaymentCaptureCompleted
        | PaypalWebhookEventType::CheckoutOrderCompleted => {
            IncomingWebhookEvent::PaymentIntentSuccess
        }
        PaypalWebhookEventType::PaymentCapturePending
        | PaypalWebhookEventType::CheckoutOrderProcessed => {
            IncomingWebhookEvent::PaymentIntentProcessing
        }
        PaypalWebhookEventType::PaymentCaptureDeclined => {
            IncomingWebhookEvent::PaymentIntentFailure
        }
        PaypalWebhookEventType::PaymentCaptureRefunded => IncomingWebhookEvent::RefundSuccess,
        // A risk dispute is a new dispute (e.g. an unauthorised transaction), not one the
        // merchant accepted.
        PaypalWebhookEventType::CustomerDisputeCreated
        | PaypalWebhookEventType::RiskDisputeCreated => IncomingWebhookEvent::DisputeOpened,
        PaypalWebhookEventType::CustomerDisputeResolved => dispute.map_or(
            IncomingWebhookEvent::EventNotSupported,
            PaypalDisputeEventResource::resolved_event,
        ),
        PaypalWebhookEventType::CustomerDisputedUpdated => dispute.map_or(
            IncomingWebhookEvent::EventNotSupported,
            PaypalDisputeEventResource::updated_event,
        ),
        PaypalWebhookEventType::PaymentAuthorizationCreated
        | PaypalWebhookEventType::PaymentAuthorizationVoided
        | PaypalWebhookEventType::CheckoutOrderApproved
        | PaypalWebhookEventType::Unknown => IncomingWebhookEvent::EventNotSupported,
        #[cfg(feature = "payouts")]
        PaypalWebhookEventType::PayoutsBatchSuccess
        | PaypalWebhookEventType::PayoutsItemSuccess => IncomingWebhookEvent::PayoutSuccess,
        #[cfg(feature = "payouts")]
        PaypalWebhookEventType::PayoutsBatchProcessing
        | PaypalWebhookEventType::PayoutsItemHeld
        | PaypalWebhookEventType::PayoutsItemUnclaimed => IncomingWebhookEvent::PayoutProcessing,
        #[cfg(feature = "payouts")]
        PaypalWebhookEventType::PayoutsBatchDenied
        | PaypalWebhookEventType::PayoutsItemDenied
        | PaypalWebhookEventType::PayoutsItemBlocked
        | PaypalWebhookEventType::PayoutsItemCanceled => IncomingWebhookEvent::PayoutCancelled,
        #[cfg(feature = "payouts")]
        PaypalWebhookEventType::PayoutsItemFailed => IncomingWebhookEvent::PayoutFailure,
        #[cfg(feature = "payouts")]
        PaypalWebhookEventType::PayoutsItemRefunded
        | PaypalWebhookEventType::PayoutsItemReturned => IncomingWebhookEvent::PayoutReversed,
    }
}

/// A resolved dispute's outcome, per the `dispute_outcome_code` definition in
/// https://developer.paypal.com/docs/api/customer-disputes/v1/.
impl From<OutcomeCode> for IncomingWebhookEvent {
    fn from(outcome_code: OutcomeCode) -> Self {
        match outcome_code {
            // `ACCEPTED` and `DENIED` are deprecated since v1.8 in favour of
            // `RESOLVED_BUYER_FAVOUR` and `RESOLVED_SELLER_FAVOUR` respectively.
            OutcomeCode::ResolvedBuyerFavour | OutcomeCode::ACCEPTED => Self::DisputeLost,
            OutcomeCode::ResolvedSellerFavour | OutcomeCode::DENIED => Self::DisputeWon,
            OutcomeCode::CanceledByBuyer => Self::DisputeCancelled,
            // Closed without a decision because another dispute was opened for the same
            // transaction.
            OutcomeCode::NONE => Self::DisputeCancelled,
            // "PayPal provided the merchant or customer with protection and the case is
            // resolved": the docs do not say which party PayPal paid, so neither won nor lost
            // can be derived. The dispute keeps its last status.
            OutcomeCode::ResolvedWithPayout | OutcomeCode::Unknown => Self::EventNotSupported,
        }
    }
}

impl TryFrom<DisputeLifeCycleStage> for enums::DisputeStage {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(dispute_life_cycle_stage: DisputeLifeCycleStage) -> Result<Self, Self::Error> {
        match dispute_life_cycle_stage {
            DisputeLifeCycleStage::Inquiry => Ok(Self::PreDispute),
            DisputeLifeCycleStage::Chargeback => Ok(Self::Dispute),
            DisputeLifeCycleStage::PreArbitration => Ok(Self::PreArbitration),
            DisputeLifeCycleStage::Arbitration => Ok(Self::PreArbitration),
            DisputeLifeCycleStage::Unknown => Err(error_stack::Report::new(
                errors::ConnectorError::WebhookBodyDecodingFailed,
            ))
            .attach_printable(
                "Received unknown paypal dispute life cycle stage; cannot determine outcome without explicit mapping",
            ),
        }
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PaypalSourceVerificationRequest {
    pub transmission_id: String,
    pub transmission_time: String,
    pub cert_url: String,
    pub transmission_sig: String,
    pub auth_algo: String,
    pub webhook_id: String,
    pub webhook_event: Secret<serde_json::Value>,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct PaypalSourceVerificationResponse {
    pub verification_status: PaypalSourceVerificationStatus,
}

#[derive(Deserialize, Serialize, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PaypalSourceVerificationStatus {
    Success,
    Failure,
    #[serde(other)]
    Unknown,
}

impl
    TryFrom<
        ResponseRouterData<
            VerifyWebhookSource,
            PaypalSourceVerificationResponse,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >,
    > for VerifyWebhookSourceRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            VerifyWebhookSource,
            PaypalSourceVerificationResponse,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(VerifyWebhookSourceResponseData {
                verify_webhook_status: VerifyWebhookStatus::from(item.response.verification_status),
            }),
            ..item.data
        })
    }
}

impl From<PaypalSourceVerificationStatus> for VerifyWebhookStatus {
    fn from(item: PaypalSourceVerificationStatus) -> Self {
        match item {
            PaypalSourceVerificationStatus::Success => Self::SourceVerified,
            PaypalSourceVerificationStatus::Failure | PaypalSourceVerificationStatus::Unknown => {
                Self::SourceNotVerified
            }
        }
    }
}

impl TryFrom<(PaypalCardWebhooks, PaypalWebhookEventType)> for PaypalPaymentsSyncResponse {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (webhook_body, webhook_event): (PaypalCardWebhooks, PaypalWebhookEventType),
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            id: webhook_body.supplementary_data.related_ids.order_id.clone(),
            status: PaypalPaymentStatus::try_from(webhook_event)?,
            amount: webhook_body.amount,
            supplementary_data: webhook_body.supplementary_data,
            invoice_id: webhook_body.invoice_id,
            payer: webhook_body.payer,
        })
    }
}

impl TryFrom<(PaypalRedirectsWebhooks, PaypalWebhookEventType)> for PaypalOrdersResponse {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (webhook_body, webhook_event): (PaypalRedirectsWebhooks, PaypalWebhookEventType),
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            id: webhook_body.id,
            intent: webhook_body.intent,
            status: Some(PaypalOrderStatus::try_from(webhook_event)?),
            purchase_units: webhook_body.purchase_units,
            payment_source: None,
            payer: webhook_body.payer,
        })
    }
}

impl TryFrom<(PaypalRefundWebhooks, PaypalWebhookEventType)> for RefundSyncResponse {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        (webhook_body, webhook_event): (PaypalRefundWebhooks, PaypalWebhookEventType),
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            id: webhook_body.id,
            status: RefundStatus::try_from(webhook_event)
                .attach_printable("Could not find suitable webhook event")?,
        })
    }
}

impl TryFrom<PaypalWebhookEventType> for PaypalPaymentStatus {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(event: PaypalWebhookEventType) -> Result<Self, Self::Error> {
        match event {
            PaypalWebhookEventType::PaymentCaptureCompleted
            | PaypalWebhookEventType::CheckoutOrderCompleted => Ok(Self::Completed),
            PaypalWebhookEventType::PaymentAuthorizationVoided => Ok(Self::Voided),
            PaypalWebhookEventType::PaymentCaptureDeclined => Ok(Self::Declined),
            PaypalWebhookEventType::PaymentCapturePending
            | PaypalWebhookEventType::CheckoutOrderApproved
            | PaypalWebhookEventType::CheckoutOrderProcessed => Ok(Self::Pending),
            PaypalWebhookEventType::PaymentAuthorizationCreated => Ok(Self::Created),
            PaypalWebhookEventType::PaymentCaptureRefunded => Ok(Self::Refunded),
            PaypalWebhookEventType::CustomerDisputeCreated
            | PaypalWebhookEventType::CustomerDisputeResolved
            | PaypalWebhookEventType::CustomerDisputedUpdated
            | PaypalWebhookEventType::RiskDisputeCreated
            | PaypalWebhookEventType::Unknown => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
            #[cfg(feature = "payouts")]
            PaypalWebhookEventType::PayoutsBatchDenied
            | PaypalWebhookEventType::PayoutsBatchProcessing
            | PaypalWebhookEventType::PayoutsBatchSuccess
            | PaypalWebhookEventType::PayoutsItemBlocked
            | PaypalWebhookEventType::PayoutsItemCanceled
            | PaypalWebhookEventType::PayoutsItemDenied
            | PaypalWebhookEventType::PayoutsItemFailed
            | PaypalWebhookEventType::PayoutsItemHeld
            | PaypalWebhookEventType::PayoutsItemRefunded
            | PaypalWebhookEventType::PayoutsItemReturned
            | PaypalWebhookEventType::PayoutsItemSuccess
            | PaypalWebhookEventType::PayoutsItemUnclaimed => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
        }
    }
}

impl TryFrom<PaypalWebhookEventType> for RefundStatus {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(event: PaypalWebhookEventType) -> Result<Self, Self::Error> {
        match event {
            PaypalWebhookEventType::PaymentCaptureRefunded => Ok(Self::Completed),
            PaypalWebhookEventType::PaymentAuthorizationCreated
            | PaypalWebhookEventType::PaymentAuthorizationVoided
            | PaypalWebhookEventType::PaymentCaptureDeclined
            | PaypalWebhookEventType::PaymentCaptureCompleted
            | PaypalWebhookEventType::PaymentCapturePending
            | PaypalWebhookEventType::CheckoutOrderApproved
            | PaypalWebhookEventType::CheckoutOrderCompleted
            | PaypalWebhookEventType::CheckoutOrderProcessed
            | PaypalWebhookEventType::CustomerDisputeCreated
            | PaypalWebhookEventType::CustomerDisputeResolved
            | PaypalWebhookEventType::CustomerDisputedUpdated
            | PaypalWebhookEventType::RiskDisputeCreated
            | PaypalWebhookEventType::Unknown => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
            #[cfg(feature = "payouts")]
            PaypalWebhookEventType::PayoutsBatchDenied
            | PaypalWebhookEventType::PayoutsBatchProcessing
            | PaypalWebhookEventType::PayoutsBatchSuccess
            | PaypalWebhookEventType::PayoutsItemBlocked
            | PaypalWebhookEventType::PayoutsItemCanceled
            | PaypalWebhookEventType::PayoutsItemDenied
            | PaypalWebhookEventType::PayoutsItemFailed
            | PaypalWebhookEventType::PayoutsItemHeld
            | PaypalWebhookEventType::PayoutsItemRefunded
            | PaypalWebhookEventType::PayoutsItemReturned
            | PaypalWebhookEventType::PayoutsItemSuccess
            | PaypalWebhookEventType::PayoutsItemUnclaimed => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
        }
    }
}

#[cfg(feature = "payouts")]
impl TryFrom<PaypalWebhookEventType> for PaypalFulfillStatus {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(event: PaypalWebhookEventType) -> Result<Self, Self::Error> {
        match event {
            PaypalWebhookEventType::PayoutsBatchSuccess
            | PaypalWebhookEventType::PayoutsItemSuccess => Ok(Self::Success),
            PaypalWebhookEventType::PayoutsBatchProcessing => Ok(Self::Processing),
            PaypalWebhookEventType::PayoutsItemHeld
            | PaypalWebhookEventType::PayoutsItemUnclaimed => Ok(Self::Pending),
            PaypalWebhookEventType::PayoutsItemBlocked
            | PaypalWebhookEventType::PayoutsItemCanceled => Ok(Self::Cancelled),
            PaypalWebhookEventType::PayoutsBatchDenied
            | PaypalWebhookEventType::PayoutsItemDenied => Ok(Self::Denied),
            PaypalWebhookEventType::PayoutsItemFailed => Ok(Self::Failed),
            PaypalWebhookEventType::PayoutsItemRefunded => Ok(Self::Refunded),
            PaypalWebhookEventType::PayoutsItemReturned => Ok(Self::Returned),
            PaypalWebhookEventType::PaymentCaptureRefunded
            | PaypalWebhookEventType::PaymentAuthorizationCreated
            | PaypalWebhookEventType::PaymentAuthorizationVoided
            | PaypalWebhookEventType::PaymentCaptureDeclined
            | PaypalWebhookEventType::PaymentCaptureCompleted
            | PaypalWebhookEventType::PaymentCapturePending
            | PaypalWebhookEventType::CheckoutOrderApproved
            | PaypalWebhookEventType::CheckoutOrderCompleted
            | PaypalWebhookEventType::CheckoutOrderProcessed
            | PaypalWebhookEventType::CustomerDisputeCreated
            | PaypalWebhookEventType::CustomerDisputeResolved
            | PaypalWebhookEventType::CustomerDisputedUpdated
            | PaypalWebhookEventType::RiskDisputeCreated
            | PaypalWebhookEventType::Unknown => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
        }
    }
}

impl TryFrom<PaypalWebhookEventType> for PaypalOrderStatus {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(event: PaypalWebhookEventType) -> Result<Self, Self::Error> {
        match event {
            PaypalWebhookEventType::PaymentCaptureCompleted
            | PaypalWebhookEventType::CheckoutOrderCompleted => Ok(Self::Completed),
            PaypalWebhookEventType::PaymentAuthorizationVoided => Ok(Self::Voided),
            PaypalWebhookEventType::PaymentCapturePending
            | PaypalWebhookEventType::CheckoutOrderProcessed => Ok(Self::Pending),
            PaypalWebhookEventType::PaymentAuthorizationCreated => Ok(Self::Created),
            PaypalWebhookEventType::CheckoutOrderApproved
            | PaypalWebhookEventType::PaymentCaptureDeclined
            | PaypalWebhookEventType::PaymentCaptureRefunded
            | PaypalWebhookEventType::CustomerDisputeCreated
            | PaypalWebhookEventType::CustomerDisputeResolved
            | PaypalWebhookEventType::CustomerDisputedUpdated
            | PaypalWebhookEventType::RiskDisputeCreated
            | PaypalWebhookEventType::Unknown => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
            #[cfg(feature = "payouts")]
            PaypalWebhookEventType::PayoutsBatchDenied
            | PaypalWebhookEventType::PayoutsBatchProcessing
            | PaypalWebhookEventType::PayoutsBatchSuccess
            | PaypalWebhookEventType::PayoutsItemBlocked
            | PaypalWebhookEventType::PayoutsItemCanceled
            | PaypalWebhookEventType::PayoutsItemDenied
            | PaypalWebhookEventType::PayoutsItemFailed
            | PaypalWebhookEventType::PayoutsItemHeld
            | PaypalWebhookEventType::PayoutsItemRefunded
            | PaypalWebhookEventType::PayoutsItemReturned
            | PaypalWebhookEventType::PayoutsItemSuccess
            | PaypalWebhookEventType::PayoutsItemUnclaimed => {
                Err(errors::ConnectorError::WebhookEventTypeNotFound.into())
            }
        }
    }
}

impl TryFrom<&VerifyWebhookSourceRequestData> for PaypalSourceVerificationRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(req: &VerifyWebhookSourceRequestData) -> Result<Self, Self::Error> {
        let req_body = serde_json::from_slice(&req.webhook_body)
            .change_context(errors::ConnectorError::WebhookBodyDecodingFailed)?;
        Ok(Self {
            transmission_id: get_headers(
                &req.webhook_headers,
                webhook_headers::PAYPAL_TRANSMISSION_ID,
            )
            .change_context(errors::ConnectorError::WebhookSourceVerificationFailed)?,
            transmission_time: get_headers(
                &req.webhook_headers,
                webhook_headers::PAYPAL_TRANSMISSION_TIME,
            )?,
            cert_url: get_headers(&req.webhook_headers, webhook_headers::PAYPAL_CERT_URL)?,
            transmission_sig: get_headers(
                &req.webhook_headers,
                webhook_headers::PAYPAL_TRANSMISSION_SIG,
            )?,
            auth_algo: get_headers(&req.webhook_headers, webhook_headers::PAYPAL_AUTH_ALGO)?,
            webhook_id: String::from_utf8(req.merchant_secret.secret.to_vec())
                .change_context(errors::ConnectorError::WebhookVerificationSecretNotFound)
                .attach_printable("Could not convert secret to UTF-8")?,
            webhook_event: Secret::new(req_body),
        })
    }
}

fn get_headers(
    header: &actix_web::http::header::HeaderMap,
    key: &'static str,
) -> CustomResult<String, errors::ConnectorError> {
    let header_value = header
        .get(key)
        .map(|value| value.to_str())
        .ok_or(errors::ConnectorError::MissingRequiredField {
            field_name: key.into(),
        })?
        .change_context(errors::ConnectorError::InvalidDataFormat {
            field_name: key.into(),
        })?
        .to_owned();
    Ok(header_value)
}

impl From<OrderErrorDetails> for utils::ErrorCodeAndMessage {
    fn from(error: OrderErrorDetails) -> Self {
        Self {
            error_code: error.issue.to_string(),
            error_message: error.issue,
        }
    }
}

impl From<ErrorDetails> for utils::ErrorCodeAndMessage {
    fn from(error: ErrorDetails) -> Self {
        Self {
            error_code: error.issue.to_string(),
            error_message: error.issue.to_string(),
        }
    }
}

fn get_paypal_error_message(error_code: &str) -> Option<&str> {
    match error_code {
        "00N7" | "RESPONSE_00N7" => Some("CVV2_FAILURE_POSSIBLE_RETRY_WITH_CVV."),
        "0390" | "RESPONSE_0390" => Some("ACCOUNT_NOT_FOUND."),
        "0500" | "RESPONSE_0500" => Some("DO_NOT_HONOR."),
        "0580" | "RESPONSE_0580" => Some("UNAUTHORIZED_TRANSACTION."),
        "0800" | "RESPONSE_0800" => Some("BAD_RESPONSE_REVERSAL_REQUIRED."),
        "0880" | "RESPONSE_0880" => Some("CRYPTOGRAPHIC_FAILURE."),
        "0890" | "RESPONSE_0890" => Some("UNACCEPTABLE_PIN."),
        "0960" | "RESPONSE_0960" => Some("SYSTEM_MALFUNCTION."),
        "0R00" | "RESPONSE_0R00" => Some("CANCELLED_PAYMENT."),
        "1000" | "RESPONSE_1000" => Some("PARTIAL_AUTHORIZATION."),
        "10BR" | "RESPONSE_10BR" => Some("ISSUER_REJECTED."),
        "1300" | "RESPONSE_1300" => Some("INVALID_DATA_FORMAT."),
        "1310" | "RESPONSE_1310" => Some("INVALID_AMOUNT."),
        "1312" | "RESPONSE_1312" => Some("INVALID_TRANSACTION_CARD_ISSUER_ACQUIRER."),
        "1317" | "RESPONSE_1317" => Some("INVALID_CAPTURE_DATE."),
        "1320" | "RESPONSE_1320" => Some("INVALID_CURRENCY_CODE."),
        "1330" | "RESPONSE_1330" => Some("INVALID_ACCOUNT."),
        "1335" | "RESPONSE_1335" => Some("INVALID_ACCOUNT_RECURRING."),
        "1340" | "RESPONSE_1340" => Some("INVALID_TERMINAL."),
        "1350" | "RESPONSE_1350" => Some("INVALID_MERCHANT."),
        "1352" | "RESPONSE_1352" => Some("RESTRICTED_OR_INACTIVE_ACCOUNT."),
        "1360" | "RESPONSE_1360" => Some("BAD_PROCESSING_CODE."),
        "1370" | "RESPONSE_1370" => Some("INVALID_MCC."),
        "1380" | "RESPONSE_1380" => Some("INVALID_EXPIRATION."),
        "1382" | "RESPONSE_1382" => Some("INVALID_CARD_VERIFICATION_VALUE."),
        "1384" | "RESPONSE_1384" => Some("INVALID_LIFE_CYCLE_OF_TRANSACTION."),
        "1390" | "RESPONSE_1390" => Some("INVALID_ORDER."),
        "1393" | "RESPONSE_1393" => Some("TRANSACTION_CANNOT_BE_COMPLETED."),
        "5100" | "RESPONSE_5100" => Some("GENERIC_DECLINE."),
        "5110" | "RESPONSE_5110" => Some("CVV2_FAILURE."),
        "5120" | "RESPONSE_5120" => Some("INSUFFICIENT_FUNDS."),
        "5130" | "RESPONSE_5130" => Some("INVALID_PIN."),
        "5135" | "RESPONSE_5135" => Some("DECLINED_PIN_TRY_EXCEEDED."),
        "5140" | "RESPONSE_5140" => Some("CARD_CLOSED."),
        "5150" | "RESPONSE_5150" => Some(
            "PICKUP_CARD_SPECIAL_CONDITIONS. Try using another card. Do not retry the same card.",
        ),
        "5160" | "RESPONSE_5160" => Some("UNAUTHORIZED_USER."),
        "5170" | "RESPONSE_5170" => Some("AVS_FAILURE."),
        "5180" | "RESPONSE_5180" => {
            Some("INVALID_OR_RESTRICTED_CARD. Try using another card. Do not retry the same card.")
        }
        "5190" | "RESPONSE_5190" => Some("SOFT_AVS."),
        "5200" | "RESPONSE_5200" => Some("DUPLICATE_TRANSACTION."),
        "5210" | "RESPONSE_5210" => Some("INVALID_TRANSACTION."),
        "5400" | "RESPONSE_5400" => Some("EXPIRED_CARD."),
        "5500" | "RESPONSE_5500" => Some("INCORRECT_PIN_REENTER."),
        "5650" | "RESPONSE_5650" => Some("DECLINED_SCA_REQUIRED."),
        "5700" | "RESPONSE_5700" => {
            Some("TRANSACTION_NOT_PERMITTED. Outside of scope of accepted business.")
        }
        "5710" | "RESPONSE_5710" => Some("TX_ATTEMPTS_EXCEED_LIMIT."),
        "5800" | "RESPONSE_5800" => Some("REVERSAL_REJECTED."),
        "5900" | "RESPONSE_5900" => Some("INVALID_ISSUE."),
        "5910" | "RESPONSE_5910" => Some("ISSUER_NOT_AVAILABLE_NOT_RETRIABLE."),
        "5920" | "RESPONSE_5920" => Some("ISSUER_NOT_AVAILABLE_RETRIABLE."),
        "5930" | "RESPONSE_5930" => Some("CARD_NOT_ACTIVATED."),
        "5950" | "RESPONSE_5950" => Some(
            "DECLINED_DUE_TO_UPDATED_ACCOUNT. External decline as an updated card has been issued.",
        ),
        "6300" | "RESPONSE_6300" => Some("ACCOUNT_NOT_ON_FILE."),
        "7700" | "RESPONSE_7700" => Some("ERROR_3DS."),
        "7710" | "RESPONSE_7710" => Some("AUTHENTICATION_FAILED."),
        "7800" | "RESPONSE_7800" => Some("BIN_ERROR."),
        "7900" | "RESPONSE_7900" => Some("PIN_ERROR."),
        "8000" | "RESPONSE_8000" => Some("PROCESSOR_SYSTEM_ERROR."),
        "8010" | "RESPONSE_8010" => Some("HOST_KEY_ERROR."),
        "8020" | "RESPONSE_8020" => Some("CONFIGURATION_ERROR."),
        "8030" | "RESPONSE_8030" => Some("UNSUPPORTED_OPERATION."),
        "8100" | "RESPONSE_8100" => Some("FATAL_COMMUNICATION_ERROR."),
        "8110" | "RESPONSE_8110" => Some("RETRIABLE_COMMUNICATION_ERROR."),
        "8220" | "RESPONSE_8220" => Some("SYSTEM_UNAVAILABLE."),
        "9100" | "RESPONSE_9100" => Some("DECLINED_PLEASE_RETRY. Retry."),
        "9500" | "RESPONSE_9500" => {
            Some("SUSPECTED_FRAUD. Try using another card. Do not retry the same card.")
        }
        "9510" | "RESPONSE_9510" => Some("SECURITY_VIOLATION."),
        "9520" | "RESPONSE_9520" => {
            Some("LOST_OR_STOLEN. Try using another card. Do not retry the same card.")
        }
        "9540" | "RESPONSE_9540" => Some("REFUSED_CARD."),
        "9600" | "RESPONSE_9600" => Some("UNRECOGNIZED_RESPONSE_CODE."),
        "PCNR" | "RESPONSE_PCNR" => Some("CONTINGENCIES_NOT_RESOLVED."),
        "PCVV" | "RESPONSE_PCVV" => Some("CVV_FAILURE."),
        "PP06" | "RESPONSE_PP06" => Some("ACCOUNT_CLOSED. A previously open account is now closed"),
        "PPRN" | "RESPONSE_PPRN" => Some("REATTEMPT_NOT_PERMITTED."),
        "PPAD" | "RESPONSE_PPAD" => Some("BILLING_ADDRESS."),
        "PPAB" | "RESPONSE_PPAB" => Some("ACCOUNT_BLOCKED_BY_ISSUER."),
        "PPAE" | "RESPONSE_PPAE" => Some("AMEX_DISABLED."),
        "PPAG" | "RESPONSE_PPAG" => Some("ADULT_GAMING_UNSUPPORTED."),
        "PPAI" | "RESPONSE_PPAI" => Some("AMOUNT_INCOMPATIBLE."),
        "PPAR" | "RESPONSE_PPAR" => Some("AUTH_RESULT."),
        "PPAU" | "RESPONSE_PPAU" => Some("MCC_CODE."),
        "PPAV" | "RESPONSE_PPAV" => Some("ARC_AVS."),
        "PPAX" | "RESPONSE_PPAX" => Some("AMOUNT_EXCEEDED."),
        "PPBG" | "RESPONSE_PPBG" => Some("BAD_GAMING."),
        "PPC2" | "RESPONSE_PPC2" => Some("ARC_CVV."),
        "PPCE" | "RESPONSE_PPCE" => Some("CE_REGISTRATION_INCOMPLETE."),
        "PPCO" | "RESPONSE_PPCO" => Some("COUNTRY."),
        "PPCR" | "RESPONSE_PPCR" => Some("CREDIT_ERROR."),
        "PPCT" | "RESPONSE_PPCT" => Some("CARD_TYPE_UNSUPPORTED."),
        "PPCU" | "RESPONSE_PPCU" => Some("CURRENCY_USED_INVALID."),
        "PPD3" | "RESPONSE_PPD3" => Some("SECURE_ERROR_3DS."),
        "PPDC" | "RESPONSE_PPDC" => Some("DCC_UNSUPPORTED."),
        "PPDI" | "RESPONSE_PPDI" => Some("DINERS_REJECT."),
        "PPDV" | "RESPONSE_PPDV" => Some("AUTH_MESSAGE."),
        "PPDT" | "RESPONSE_PPDT" => Some("DECLINE_THRESHOLD_BREACH."),
        "PPEF" | "RESPONSE_PPEF" => Some("EXPIRED_FUNDING_INSTRUMENT."),
        "PPEL" | "RESPONSE_PPEL" => Some("EXCEEDS_FREQUENCY_LIMIT."),
        "PPER" | "RESPONSE_PPER" => Some("INTERNAL_SYSTEM_ERROR."),
        "PPEX" | "RESPONSE_PPEX" => Some("EXPIRY_DATE."),
        "PPFE" | "RESPONSE_PPFE" => Some("FUNDING_SOURCE_ALREADY_EXISTS."),
        "PPFI" | "RESPONSE_PPFI" => Some("INVALID_FUNDING_INSTRUMENT."),
        "PPFR" | "RESPONSE_PPFR" => Some("RESTRICTED_FUNDING_INSTRUMENT."),
        "PPFV" | "RESPONSE_PPFV" => Some("FIELD_VALIDATION_FAILED."),
        "PPGR" | "RESPONSE_PPGR" => Some("GAMING_REFUND_ERROR."),
        "PPH1" | "RESPONSE_PPH1" => Some("H1_ERROR."),
        "PPIF" | "RESPONSE_PPIF" => Some("IDEMPOTENCY_FAILURE."),
        "PPII" | "RESPONSE_PPII" => Some("INVALID_INPUT_FAILURE."),
        "PPIM" | "RESPONSE_PPIM" => Some("ID_MISMATCH."),
        "PPIT" | "RESPONSE_PPIT" => Some("INVALID_TRACE_ID."),
        "PPLR" | "RESPONSE_PPLR" => Some("LATE_REVERSAL."),
        "PPLS" | "RESPONSE_PPLS" => Some("LARGE_STATUS_CODE."),
        "PPMB" | "RESPONSE_PPMB" => Some("MISSING_BUSINESS_RULE_OR_DATA."),
        "PPMC" | "RESPONSE_PPMC" => Some("BLOCKED_Mastercard."),
        "PPMD" | "RESPONSE_PPMD" => Some("DEPRECATED The PPMD value has been deprecated."),
        "PPNC" | "RESPONSE_PPNC" => Some("NOT_SUPPORTED_NRC."),
        "PPNL" | "RESPONSE_PPNL" => Some("EXCEEDS_NETWORK_FREQUENCY_LIMIT."),
        "PPNM" | "RESPONSE_PPNM" => Some("NO_MID_FOUND."),
        "PPNT" | "RESPONSE_PPNT" => Some("NETWORK_ERROR."),
        "PPPH" | "RESPONSE_PPPH" => Some("NO_PHONE_FOR_DCC_TRANSACTION."),
        "PPPI" | "RESPONSE_PPPI" => Some("INVALID_PRODUCT."),
        "PPPM" | "RESPONSE_PPPM" => Some("INVALID_PAYMENT_METHOD."),
        "PPQC" | "RESPONSE_PPQC" => Some("QUASI_CASH_UNSUPPORTED."),
        "PPRE" | "RESPONSE_PPRE" => Some("UNSUPPORT_REFUND_ON_PENDING_BC."),
        "PPRF" | "RESPONSE_PPRF" => Some("INVALID_PARENT_TRANSACTION_STATUS."),
        "PPRR" | "RESPONSE_PPRR" => Some("MERCHANT_NOT_REGISTERED."),
        "PPS0" | "RESPONSE_PPS0" => Some("BANKAUTH_ROW_MISMATCH."),
        "PPS1" | "RESPONSE_PPS1" => Some("BANKAUTH_ROW_SETTLED."),
        "PPS2" | "RESPONSE_PPS2" => Some("BANKAUTH_ROW_VOIDED."),
        "PPS3" | "RESPONSE_PPS3" => Some("BANKAUTH_EXPIRED."),
        "PPS4" | "RESPONSE_PPS4" => Some("CURRENCY_MISMATCH."),
        "PPS5" | "RESPONSE_PPS5" => Some("CREDITCARD_MISMATCH."),
        "PPS6" | "RESPONSE_PPS6" => Some("AMOUNT_MISMATCH."),
        "PPSC" | "RESPONSE_PPSC" => Some("ARC_SCORE."),
        "PPSD" | "RESPONSE_PPSD" => Some("STATUS_DESCRIPTION."),
        "PPSE" | "RESPONSE_PPSE" => Some("AMEX_DENIED."),
        "PPTE" | "RESPONSE_PPTE" => Some("VERIFICATION_TOKEN_EXPIRED."),
        "PPTF" | "RESPONSE_PPTF" => Some("INVALID_TRACE_REFERENCE."),
        "PPTI" | "RESPONSE_PPTI" => Some("INVALID_TRANSACTION_ID."),
        "PPTR" | "RESPONSE_PPTR" => Some("VERIFICATION_TOKEN_REVOKED."),
        "PPTT" | "RESPONSE_PPTT" => Some("TRANSACTION_TYPE_UNSUPPORTED."),
        "PPTV" | "RESPONSE_PPTV" => Some("INVALID_VERIFICATION_TOKEN."),
        "PPUA" | "RESPONSE_PPUA" => Some("USER_NOT_AUTHORIZED."),
        "PPUC" | "RESPONSE_PPUC" => Some("CURRENCY_CODE_UNSUPPORTED."),
        "PPUE" | "RESPONSE_PPUE" => Some("UNSUPPORT_ENTITY."),
        "PPUI" | "RESPONSE_PPUI" => Some("UNSUPPORT_INSTALLMENT."),
        "PPUP" | "RESPONSE_PPUP" => Some("UNSUPPORT_POS_FLAG."),
        "PPUR" | "RESPONSE_PPUR" => Some("UNSUPPORTED_REVERSAL."),
        "PPVC" | "RESPONSE_PPVC" => Some("VALIDATE_CURRENCY."),
        "PPVE" | "RESPONSE_PPVE" => Some("VALIDATION_ERROR."),
        "PPVT" | "RESPONSE_PPVT" => Some("VIRTUAL_TERMINAL_UNSUPPORTED."),
        _ => None,
    }
}

/// Events a registered PayPal webhook delivers: the dispute life cycle only. Payment events are
/// not subscribed by this registration.
pub const PAYPAL_DISPUTE_WEBHOOK_EVENTS: [&str; 4] = [
    "CUSTOMER.DISPUTE.CREATED",
    "CUSTOMER.DISPUTE.UPDATED",
    "CUSTOMER.DISPUTE.RESOLVED",
    "RISK.DISPUTE.CREATED",
];

/// `POST /v1/notifications/webhooks` body.
#[derive(Debug, Serialize)]
pub struct PaypalWebhookCreateRequest {
    url: Secret<String>,
    event_types: Vec<PaypalWebhookEventName>,
}

#[derive(Debug, Serialize)]
pub struct PaypalWebhookEventName {
    name: &'static str,
}

impl TryFrom<&hyperswitch_domain_models::types::ConnectorWebhookRegisterRouterData>
    for PaypalWebhookCreateRequest
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: &hyperswitch_domain_models::types::ConnectorWebhookRegisterRouterData,
    ) -> Result<Self, Self::Error> {
        // With partner credentials the access token belongs to the shared partner app, so the
        // webhook would be created there (one app, at most 10 webhooks, every partner merchant's
        // disputes) instead of on the merchant's own REST app: refuse before calling PayPal.
        match PaypalAuthType::try_from(&item.connector_auth_type)?.get_credentials()? {
            PaypalConnectorCredentials::StandardIntegration(_) => {}
            PaypalConnectorCredentials::PartnerIntegration(_) => {
                Err(errors::ConnectorError::NotSupported {
                    message: "Webhook registration with partner credentials".to_string(),
                    connector: "Paypal".into(),
                })?
            }
        }
        Ok(Self {
            url: Secret::new(item.request.webhook_url.clone().expose().to_string()),
            event_types: PAYPAL_DISPUTE_WEBHOOK_EVENTS
                .iter()
                .map(|name| PaypalWebhookEventName { name })
                .collect(),
        })
    }
}

/// The created webhook. Its `id` is what verify-webhook-signature checks deliveries against.
#[derive(Debug, Deserialize, Serialize)]
pub struct PaypalWebhookCreateResponse {
    pub id: String,
}

impl
    TryFrom<
        ResponseRouterData<
            hyperswitch_domain_models::router_flow_types::merchant_connector_webhook_management::ConnectorWebhookRegister,
            PaypalWebhookCreateResponse,
            hyperswitch_domain_models::router_request_types::merchant_connector_webhook_management::ConnectorWebhookRegisterRequest,
            hyperswitch_domain_models::router_response_types::merchant_connector_webhook_management::ConnectorWebhookRegisterResponse,
        >,
    > for hyperswitch_domain_models::types::ConnectorWebhookRegisterRouterData
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            hyperswitch_domain_models::router_flow_types::merchant_connector_webhook_management::ConnectorWebhookRegister,
            PaypalWebhookCreateResponse,
            hyperswitch_domain_models::router_request_types::merchant_connector_webhook_management::ConnectorWebhookRegisterRequest,
            hyperswitch_domain_models::router_response_types::merchant_connector_webhook_management::ConnectorWebhookRegisterResponse,
        >,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(
                hyperswitch_domain_models::router_response_types::merchant_connector_webhook_management::ConnectorWebhookRegisterResponse {
                    identifier: item.data.request.scope.clone(),
                    connector_webhook_id: Some(item.response.id.clone()),
                    status: common_enums::WebhookRegistrationStatus::Success,
                    error_code: None,
                    error_message: None,
                    metadata: None,
                    webhook_secret: Some(Secret::new(item.response.id)),
                },
            ),
            ..item.data
        })
    }
}

#[cfg(test)]
mod external_refund_sync_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use std::marker::PhantomData;

    use common_utils::types::{MinorUnit, StringMajorUnitForConnector};
    use hyperswitch_domain_models::{
        payment_address::PaymentAddress,
        router_flow_types::PSync,
        router_request_types::{RefundsData, SyncRequestType},
        types::RefundsRouterData,
    };
    use serde_json::json;

    use super::*;

    const ORDER_ID: &str = "5O190127TN364715T";
    const CAPTURE_ID: &str = "3C679366HH908993F";
    const REFUND_ID: &str = "1JU08902781691411";

    pub(super) fn router_data<Flow, Req, Res>(request: Req) -> RouterData<Flow, Req, Res> {
        RouterData {
            flow: PhantomData,
            merchant_id: common_utils::id_type::MerchantId::default(),
            customer_id: None,
            connector_customer: None,
            connector: "paypal".to_string(),
            payment_id: "pay_1".to_string(),
            attempt_id: "pay_1_1".to_string(),
            tenant_id: common_utils::id_type::TenantId::try_from_string("public".to_string())
                .unwrap(),
            status: storage_enums::AttemptStatus::Charged,
            payment_method: enums::PaymentMethod::Card,
            connector_auth_type: ConnectorAuthType::HeaderKey {
                api_key: Secret::new("token".to_string()),
            },
            description: None,
            address: PaymentAddress::default(),
            auth_type: enums::AuthenticationType::NoThreeDs,
            connector_meta_data: None,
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
            connector_request_reference_id: "pay_1_1".to_string(),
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

    fn sync_request() -> PaymentsSyncData {
        PaymentsSyncData {
            connector_transaction_id: ResponseId::ConnectorTransactionId(ORDER_ID.to_string()),
            encoded_data: None,
            capture_method: None,
            connector_meta: None,
            sync_type: SyncRequestType::SinglePaymentSync,
            mandate_id: None,
            payment_method_type: None,
            currency: enums::Currency::USD,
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

    fn refund(id: &str, value: &str, status: &str) -> serde_json::Value {
        json!({
            "id": id,
            "status": status,
            "amount": {"currency_code": "USD", "value": value},
            "create_time": "2026-09-30T10:00:00Z",
            "links": [{"href": "https://api.paypal.com/v2/payments/refunds/x", "rel": "self", "method": "GET"}]
        })
    }

    /// `GET v2/checkout/orders/{id}` of a card order paid with intent CAPTURE.
    fn order(capture_status: &str, refunds: Option<Vec<serde_json::Value>>) -> serde_json::Value {
        let mut payments = json!({
            "captures": [{
                "id": CAPTURE_ID,
                "status": capture_status,
                "amount": {"currency_code": "USD", "value": "100.00"},
                "final_capture": true,
                "seller_protection": {"status": "ELIGIBLE"},
                "create_time": "2026-09-30T09:00:00Z"
            }]
        });
        if let Some(refunds) = refunds {
            payments["refunds"] = json!(refunds);
        }
        json!({
            "id": ORDER_ID,
            "intent": "CAPTURE",
            "status": "COMPLETED",
            "payment_source": {"card": {"last_digits": "1111", "brand": "VISA"}},
            "purchase_units": [{
                "reference_id": "default",
                "invoice_id": "pay_1_1",
                "amount": {"currency_code": "USD", "value": "100.00"},
                "payments": payments
            }],
            "create_time": "2026-09-30T09:00:00Z"
        })
    }

    fn parse(order: serde_json::Value) -> PaypalSyncResponse {
        serde_json::from_value(order).unwrap()
    }

    fn activity_of(
        response: &PaypalSyncResponse,
    ) -> Vec<(String, i64, storage_enums::RefundStatus)> {
        let PaypalSyncResponse::PaypalOrdersSyncResponse(order) = response else {
            panic!("not an orders response");
        };
        order
            .reported_activity(enums::Currency::USD, &StringMajorUnitForConnector)
            .map(|activity| {
                assert!(activity.dispute.is_none());
                activity
                    .refunds
                    .into_iter()
                    .map(|refund| {
                        (
                            refund.connector_refund_id,
                            refund.amount.get_amount_as_i64(),
                            refund.status,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn sync(
        order: serde_json::Value,
        attempt_status: storage_enums::AttemptStatus,
        orders_sync_of_card: bool,
    ) -> RouterData<PSync, PaymentsSyncData, PaymentsResponseData> {
        let response = parse(order);
        let reported = match &response {
            PaypalSyncResponse::PaypalOrdersSyncResponse(order) => {
                order.reported_activity(enums::Currency::USD, &StringMajorUnitForConnector)
            }
            _ => None,
        };
        let mut data = router_data::<PSync, PaymentsSyncData, PaymentsResponseData>(sync_request());
        data.status = attempt_status;
        let built = RouterData::foreign_try_from((
            ResponseRouterData {
                response,
                data,
                http_code: 200,
            },
            None,
        ))
        .unwrap();
        finish_payment_sync(
            built,
            attempt_status,
            &ResponseId::ConnectorTransactionId(ORDER_ID.to_string()),
            reported,
            orders_sync_of_card,
        )
    }

    #[test]
    fn external_refund_on_a_charged_order_is_reported_and_the_payment_stays_charged() {
        let data = sync(
            order(
                "PARTIALLY_REFUNDED",
                Some(vec![refund(REFUND_ID, "25.00", "COMPLETED")]),
            ),
            storage_enums::AttemptStatus::Charged,
            true,
        );
        assert_eq!(data.status, storage_enums::AttemptStatus::Charged);
        let activity = data
            .connector_response
            .as_ref()
            .and_then(|response| response.get_reported_activity())
            .expect("the refund must be reported");
        assert_eq!(activity.refunds.len(), 1);
        assert_eq!(activity.refunds[0].connector_refund_id, REFUND_ID);
        assert_eq!(activity.refunds[0].amount, MinorUnit::new(2500));
        assert_eq!(
            activity.refunds[0].status,
            storage_enums::RefundStatus::Success
        );
        assert!(activity.dispute.is_none());
    }

    #[test]
    fn a_fully_refunded_capture_inside_a_completed_order_stays_charged() {
        let data = sync(
            order(
                "REFUNDED",
                Some(vec![refund(REFUND_ID, "100.00", "COMPLETED")]),
            ),
            storage_enums::AttemptStatus::Charged,
            true,
        );
        assert_eq!(data.status, storage_enums::AttemptStatus::Charged);
        let response = parse(order("REFUNDED", None));
        assert!(matches!(
            response,
            PaypalSyncResponse::PaypalOrdersSyncResponse(_)
        ));
    }

    #[test]
    fn refund_statuses_map_amounts_convert_and_unknown_ones_stay_pending() {
        let response = parse(order(
            "PARTIALLY_REFUNDED",
            Some(vec![
                refund("R_OK", "10.00", "COMPLETED"),
                refund("R_PENDING", "5.50", "PENDING"),
                refund("R_FAILED", "2.00", "FAILED"),
                refund("R_CANCELLED", "1.00", "CANCELLED"),
                refund("R_NEW", "0.25", "SOMETHING_NEW"),
            ]),
        ));
        assert_eq!(
            activity_of(&response),
            vec![
                (
                    "R_OK".to_string(),
                    1000,
                    storage_enums::RefundStatus::Success
                ),
                (
                    "R_PENDING".to_string(),
                    550,
                    storage_enums::RefundStatus::Pending
                ),
                (
                    "R_FAILED".to_string(),
                    200,
                    storage_enums::RefundStatus::Failure
                ),
                (
                    "R_CANCELLED".to_string(),
                    100,
                    storage_enums::RefundStatus::Failure
                ),
                (
                    "R_NEW".to_string(),
                    25,
                    storage_enums::RefundStatus::Pending
                ),
            ]
        );
    }

    #[test]
    fn malformed_refund_entries_are_skipped() {
        let response = parse(order(
            "PARTIALLY_REFUNDED",
            Some(vec![
                json!({"status": "COMPLETED", "amount": {"currency_code": "USD", "value": "1.00"}}),
                json!({"id": "R_NO_AMOUNT", "status": "COMPLETED"}),
                json!({"id": "R_NO_VALUE", "amount": {"currency_code": "USD"}}),
                json!({"id": "R_EMPTY_ID", "status": "COMPLETED"}),
                json!({"id": "", "amount": {"currency_code": "USD", "value": "1.00"}}),
                json!({"id": "R_EUR", "amount": {"currency_code": "EUR", "value": "1.00"}}),
                json!({"id": "R_BAD_VALUE", "amount": {"currency_code": "USD", "value": "abc"}}),
                refund("R_GOOD", "3.00", "COMPLETED"),
            ]),
        ));
        assert_eq!(
            activity_of(&response),
            vec![(
                "R_GOOD".to_string(),
                300,
                storage_enums::RefundStatus::Success
            )]
        );
    }

    #[test]
    fn orders_without_refunds_still_parse_and_report_nothing() {
        for refunds in [None, Some(vec![])] {
            let response = parse(order("COMPLETED", refunds));
            assert!(activity_of(&response).is_empty());
            let data = sync(
                order("COMPLETED", None),
                storage_enums::AttemptStatus::Charged,
                true,
            );
            assert_eq!(data.status, storage_enums::AttemptStatus::Charged);
            assert!(data
                .connector_response
                .as_ref()
                .and_then(|response| response.get_reported_activity())
                .is_none());
        }
        // The other shapes of the sync response keep parsing as before.
        let three_ds: PaypalSyncResponse = serde_json::from_value(json!({
            "id": ORDER_ID,
            "status": "PAYER_ACTION_REQUIRED",
            "payment_source": {"card": {"last_digits": "1111"}}
        }))
        .unwrap();
        assert!(matches!(
            three_ds,
            PaypalSyncResponse::PaypalThreeDsSyncResponse(_)
        ));
        let capture: PaypalSyncResponse = serde_json::from_value(json!({
            "id": CAPTURE_ID,
            "status": "COMPLETED",
            "amount": {"currency_code": "USD", "value": "100.00"},
            "supplementary_data": {"related_ids": {"order_id": ORDER_ID}}
        }))
        .unwrap();
        assert!(matches!(
            capture,
            PaypalSyncResponse::PaypalPaymentsSyncResponse(_)
        ));
    }

    #[test]
    fn serializing_an_order_without_refunds_adds_no_refunds_field() {
        let response = parse(order("COMPLETED", None));
        let value = serde_json::to_value(&response).unwrap();
        assert!(value["purchase_units"][0]["payments"]
            .get("refunds")
            .is_none());
        // and the webhook path, which re-serializes the order, still round-trips.
        assert!(serde_json::from_value::<PaypalSyncResponse>(value).is_ok());
    }

    #[test]
    fn reported_refund_id_is_the_one_the_refund_flow_stores() {
        // POST v2/payments/captures/{id}/refund answers with the refund object; the order
        // lists the very same object under `payments.refunds[]`.
        let object = refund(REFUND_ID, "25.00", "COMPLETED");
        let refund_response: RefundResponse = serde_json::from_value(object.clone()).unwrap();
        let refund_data: RefundsRouterData<Execute> = router_data(RefundsData {
            refund_id: "ref_1".to_string(),
            connector_transaction_id: ORDER_ID.to_string(),
            connector_refund_id: None,
            currency: enums::Currency::USD,
            payment_amount: 10_000,
            reason: None,
            webhook_url: None,
            refund_amount: 2500,
            connector_metadata: None,
            refund_connector_metadata: None,
            browser_info: None,
            split_refunds: None,
            minor_payment_amount: MinorUnit::new(10_000),
            minor_refund_amount: MinorUnit::new(2500),
            integrity_object: None,
            refund_status: enums::RefundStatus::Pending,
            merchant_account_id: None,
            merchant_config_currency: None,
            capture_method: Some(enums::CaptureMethod::Automatic),
            additional_payment_method_data: None,
            payment_connector_request_reference_id: None,
            payment_method_data: None,
            mandate_id: None,
            payment_feature_metadata: None,
            feature_metadata: None,
        });
        let executed =
            RefundsRouterData::<Execute>::try_from(RefundsResponseRouterData::<Execute, _> {
                response: refund_response,
                data: refund_data,
                http_code: 201,
            })
            .unwrap();
        let stored = executed.response.unwrap();

        let response = parse(order("PARTIALLY_REFUNDED", Some(vec![object])));
        let reported = activity_of(&response);
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].0, stored.connector_refund_id);
        assert_eq!(reported[0].2, stored.refund_status);
        assert_eq!(reported[0].1, 2500);
    }

    #[test]
    fn a_weaker_status_never_downgrades_a_settled_attempt_and_an_error_becomes_ok() {
        let data = sync(
            order("PENDING", None),
            storage_enums::AttemptStatus::Charged,
            true,
        );
        assert_eq!(data.status, storage_enums::AttemptStatus::Charged);
        assert!(data.response.is_ok());

        let mut built =
            router_data::<PSync, PaymentsSyncData, PaymentsResponseData>(sync_request());
        built.status = storage_enums::AttemptStatus::Failure;
        let finished = finish_payment_sync(
            built,
            storage_enums::AttemptStatus::PartialCharged,
            &ResponseId::ConnectorTransactionId(ORDER_ID.to_string()),
            None,
            true,
        );
        assert_eq!(
            finished.status,
            storage_enums::AttemptStatus::PartialCharged
        );
        match finished.response {
            Ok(PaymentsResponseData::TransactionResponse { resource_id, .. }) => {
                assert_eq!(
                    resource_id.get_connector_transaction_id().unwrap(),
                    ORDER_ID
                );
            }
            other => panic!("unexpected response {other:?}"),
        }

        // A non-settled attempt keeps whatever PayPal says.
        let data = sync(
            order("PENDING", None),
            storage_enums::AttemptStatus::Pending,
            false,
        );
        assert_eq!(data.status, storage_enums::AttemptStatus::Pending);
    }

    #[test]
    fn orders_sync_of_a_card_keeps_the_stored_metadata_untouched() {
        let kept = |orders_sync_of_card| {
            let data = sync(
                order("COMPLETED", None),
                storage_enums::AttemptStatus::Charged,
                orders_sync_of_card,
            );
            match data.response {
                Ok(PaymentsResponseData::TransactionResponse {
                    connector_metadata,
                    mandate_reference,
                    ..
                }) => (connector_metadata, *mandate_reference),
                other => panic!("unexpected response {other:?}"),
            }
        };
        let (metadata, mandate) = kept(true);
        assert!(metadata.is_none());
        assert!(mandate.is_none());
        // Wallet and bank redirect syncs (orders endpoint all along) keep their behavior.
        let (metadata, mandate) = kept(false);
        assert!(metadata.is_some());
        assert!(mandate.is_some());
    }

    /// A `PAYMENT.CAPTURE.REFUNDED` webhook body, with or without an `invoice_id`.
    fn refund_webhook_body(invoice_id: Option<&str>) -> Vec<u8> {
        let mut resource = json!({
            "id": REFUND_ID,
            "status": "COMPLETED",
            "amount": {"currency_code": "USD", "value": "3.00"},
            "seller_payable_breakdown": {
                "total_refunded_amount": {"currency_code": "USD", "value": "3.00"}
            },
            "links": [
                {"href": format!("https://api.sandbox.paypal.com/v2/payments/captures/{CAPTURE_ID}"), "rel": "up", "method": "GET"}
            ]
        });
        if let Some(invoice_id) = invoice_id {
            resource["invoice_id"] = json!(invoice_id);
        }
        serde_json::to_vec(&json!({
            "id": "WH-5",
            "resource_type": "refund",
            "event_type": "PAYMENT.CAPTURE.REFUNDED",
            "resource": resource
        }))
        .unwrap()
    }

    fn verification_request_for(body: Vec<u8>) -> Option<common_utils::request::Request> {
        use hyperswitch_interfaces::api::ConnectorIntegration;

        let mut headers = actix_web::http::header::HeaderMap::new();
        for (name, value) in [
            (webhook_headers::PAYPAL_TRANSMISSION_ID, "tid"),
            (
                webhook_headers::PAYPAL_TRANSMISSION_TIME,
                "2026-10-10T23:05:03Z",
            ),
            (
                webhook_headers::PAYPAL_CERT_URL,
                "https://api.sandbox.paypal.com/cert",
            ),
            (webhook_headers::PAYPAL_TRANSMISSION_SIG, "sig"),
            (webhook_headers::PAYPAL_AUTH_ALGO, "SHA256withRSA"),
        ] {
            headers.insert(
                actix_web::http::header::HeaderName::from_static(name),
                actix_web::http::header::HeaderValue::from_static(value),
            );
        }
        let mut data = router_data::<
            VerifyWebhookSource,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >(VerifyWebhookSourceRequestData {
            webhook_headers: headers,
            webhook_body: body,
            merchant_secret: api_models::webhooks::ConnectorWebhookSecrets {
                secret: b"WEBHOOKID1".to_vec(),
                additional_secret: None,
            },
            webhook_uri: "/webhooks/merchant/mca".parse().unwrap(),
        });
        data.connector_auth_type = ConnectorAuthType::BodyKey {
            api_key: Secret::new("secret".to_string()),
            key1: Secret::new("client".to_string()),
        };
        ConnectorIntegration::<
            VerifyWebhookSource,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >::build_request(
            crate::connectors::Paypal::new(),
            &data,
            &hyperswitch_interfaces::configs::Connectors::default(),
        )
        .unwrap()
    }

    #[test]
    fn a_refund_webhook_routed_to_its_payment_is_never_verified() {
        // No verification request: core keeps the webhook unverified and runs a live payment
        // sync (`Trigger`) instead of consuming the refund resource as the sync response.
        assert!(verification_request_for(refund_webhook_body(Some("pay_1_1"))).is_none());
        // Every other webhook is still verified with PayPal.
        assert!(verification_request_for(refund_webhook_body(None)).is_some());
        assert!(verification_request_for(refund_webhook_body(Some("4821-1"))).is_some());
        assert!(verification_request_for(
            serde_json::to_vec(&json!({
                "event_type": "CUSTOMER.DISPUTE.CREATED",
                "resource": {"invoice_number": "pay_1_1"}
            }))
            .unwrap()
        )
        .is_some());
    }

    #[test]
    fn a_refund_webhook_resource_is_never_consumed_as_a_payment_sync() {
        use hyperswitch_interfaces::{api::ConnectorIntegration, webhooks::IncomingWebhook};

        // Defense in depth for the verified path: if core ever consumed the refund resource of
        // such a webhook as the payment sync response (`HandleResponse`), the sync fails instead
        // of reading the refund as an order or capture and rewriting the attempt.
        let body = refund_webhook_body(Some("pay_1_1"));
        let headers = actix_web::http::header::HeaderMap::new();
        let request = hyperswitch_interfaces::webhooks::IncomingWebhookRequestDetails {
            method: actix_web::http::Method::POST,
            uri: "/webhooks/paypal".parse().unwrap(),
            headers: &headers,
            body: &body,
            query_params: String::new(),
        };
        let resource_object = crate::connectors::Paypal::new()
            .get_webhook_resource_object(&request)
            .unwrap();
        let response = hyperswitch_interfaces::types::Response {
            headers: None,
            response: serde_json::to_vec(&resource_object).unwrap().into(),
            status_code: 200,
        };
        let data = router_data::<PSync, PaymentsSyncData, PaymentsResponseData>(sync_request());
        let error =
            ConnectorIntegration::<PSync, PaymentsSyncData, PaymentsResponseData>::handle_response(
                crate::connectors::Paypal::new(),
                &data,
                None,
                response,
            )
            .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::ResponseDeserializationFailed
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order_detail(product_name: &str) -> OrderDetailsWithAmount {
        OrderDetailsWithAmount {
            product_name: product_name.to_string(),
            quantity: 1,
            amount: common_utils::types::MinorUnit::new(1000),
            requires_shipping: None,
            product_img_link: None,
            product_id: None,
            category: None,
            sub_category: None,
            brand: None,
            product_type: None,
            product_tax_code: None,
            tax_rate: None,
            total_tax_amount: None,
            description: None,
            sku: None,
            unit_of_measure: None,
            total_amount: None,
            unit_discount_amount: None,
            commodity_code: None,
            upc: None,
            discount_name: None,
            discount_percentage: None,
            discount_type: None,
        }
    }

    #[test]
    fn item_name_uses_first_product_name() {
        let details = vec![order_detail("Habitación doble"), order_detail("Desayuno")];
        assert_eq!(
            get_post_session_tokens_item_name(Some(&details), "pay_1_1"),
            "Habitación doble"
        );
    }

    #[test]
    fn item_name_falls_back_to_invoice_text() {
        assert_eq!(
            get_post_session_tokens_item_name(None, "pay_1_1"),
            "Payment for invoice pay_1_1"
        );
        assert_eq!(
            get_post_session_tokens_item_name(Some(&[]), "pay_1_1"),
            "Payment for invoice pay_1_1"
        );
        let blank = vec![order_detail("   ")];
        assert_eq!(
            get_post_session_tokens_item_name(Some(&blank), "pay_1_1"),
            "Payment for invoice pay_1_1"
        );
    }

    #[test]
    fn truncation_counts_characters_not_bytes() {
        let long = "ñ".repeat(200);
        let truncated = truncate_to_paypal_limit(&long);
        assert_eq!(truncated.chars().count(), PAYPAL_MAX_TEXT_LENGTH);
        assert!(truncated.len() > PAYPAL_MAX_TEXT_LENGTH);
        assert_eq!(truncate_to_paypal_limit("short"), "short");
        let details = vec![order_detail(&"á".repeat(300))];
        assert_eq!(
            get_post_session_tokens_item_name(Some(&details), "x")
                .chars()
                .count(),
            PAYPAL_MAX_TEXT_LENGTH
        );
    }

    #[test]
    fn shipping_preference_depends_on_shipping_address() {
        assert!(matches!(
            get_shipping_preference(true),
            ShippingPreference::GetFromFile
        ));
        assert!(matches!(
            get_shipping_preference(false),
            ShippingPreference::NoShipping
        ));
    }

    #[test]
    fn no_shipping_preference_serializes_as_paypal_expects() {
        assert_eq!(
            serde_json::to_value(ShippingPreference::NoShipping).unwrap(),
            serde_json::json!("NO_SHIPPING")
        );
    }

    #[test]
    fn purchase_unit_omits_missing_description() {
        let mut unit = PurchaseUnitRequest::default();
        let value = serde_json::to_value(&unit).unwrap();
        assert!(value.get("description").is_none());
        unit.description = Some("Reserva".to_string());
        let value = serde_json::to_value(&unit).unwrap();
        assert_eq!(value["description"], "Reserva");
    }

    #[test]
    fn sdk_experience_context_omits_return_and_cancel_urls() {
        let context = ContextStruct {
            return_url: None,
            cancel_url: None,
            user_action: Some(UserAction::PayNow),
            shipping_preference: ShippingPreference::NoShipping,
        };
        assert_eq!(
            serde_json::to_value(&context).unwrap(),
            serde_json::json!({"user_action": "PAY_NOW", "shipping_preference": "NO_SHIPPING"})
        );
    }
}

#[cfg(test)]
mod bcdc_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use common_utils::types::{MinorUnit, StringMajorUnitForConnector};
    use hyperswitch_domain_models::{
        address::{Address as DomainAddress, AddressDetails},
        payment_address::PaymentAddress,
        router_request_types::CompleteAuthorizeData,
    };
    use hyperswitch_interfaces::api::{ConnectorSpecifications, CurrentFlowInfo};
    use serde_json::json;

    use super::{external_refund_sync_tests::router_data, *};
    use crate::connectors::Paypal;

    const ORDER_ID: &str = "5O190127TN364715T";

    fn amount_100() -> StringMajorUnit {
        utils::convert_amount(
            &StringMajorUnitForConnector,
            MinorUnit::new(10_000),
            enums::Currency::USD,
        )
        .unwrap()
    }

    fn card() -> hyperswitch_domain_models::payment_method_data::Card {
        hyperswitch_domain_models::payment_method_data::Card {
            card_number: cards::CardNumber::try_from("4032032941822931".to_string()).unwrap(),
            card_exp_month: Secret::new("01".to_string()),
            card_exp_year: Secret::new("2029".to_string()),
            card_cvc: Secret::new("321".to_string()),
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
            card_holder_name: Some(Secret::new("Jane Doe".to_string())),
            co_badged_card_data: None,
        }
    }

    fn billing() -> DomainAddress {
        DomainAddress {
            address: Some(AddressDetails {
                city: Some("Sao Paulo".to_string()),
                country: Some(enums::CountryAlpha2::BR),
                line1: Some(Secret::new("Av Paulista 1000".to_string())),
                line2: Some(Secret::new("Apto 12".to_string())),
                line3: None,
                zip: Some(Secret::new("01310-100".to_string())),
                state: Some(Secret::new("SP".to_string())),
                first_name: Some(Secret::new("Jane".to_string())),
                last_name: Some(Secret::new("Doe".to_string())),
                origin_zip: None,
            }),
            phone: None,
            email: None,
        }
    }

    fn metadata(entries: serde_json::Value) -> Option<serde_json::Value> {
        Some(entries)
    }

    fn bcdc_metadata() -> Option<serde_json::Value> {
        metadata(json!({"paypal_card_flow": "bcdc"}))
    }

    fn authorize_data(
        payment_method_data: PaymentMethodData,
        metadata: Option<serde_json::Value>,
    ) -> PaymentsAuthorizeData {
        PaymentsAuthorizeData {
            currency: enums::Currency::USD,
            payment_method_data,
            confirm: true,
            mandate_id: None,
            setup_future_usage: None,
            off_session: None,
            setup_mandate_details: None,
            router_return_url: None,
            email: None,
            customer_name: None,
            amount: 10_000,
            order_tax_amount: None,
            minor_amount: MinorUnit::new(10_000),
            capture_method: Some(enums::CaptureMethod::Automatic),
            webhook_url: None,
            complete_authorize_url: Some(Secret::new("https://hs.example/complete".to_string())),
            browser_info: None,
            order_details: None,
            order_category: None,
            session_token: None,
            enrolled_for_3ds: false,
            related_transaction_id: None,
            payment_experience: None,
            payment_method_type: None,
            customer_id: None,
            surcharge_details: None,
            request_extended_authorization: None,
            request_incremental_authorization: false,
            metadata,
            authentication_data: None,
            ucs_authentication_data: None,
            force_3ds_challenge: None,
            customer_acceptance: None,
            split_payments: None,
            guest_customer: None,
            merchant_order_reference_id: None,
            integrity_object: None,
            additional_payment_method_data: None,
            shipping_cost: None,
            merchant_account_id: None,
            merchant_config_currency: None,
            connector_testing_data: None,
            order_id: None,
            locale: None,
            payment_channel: None,
            enable_partial_authorization: None,
            enable_overcapture: None,
            is_stored_credential: None,
            mit_category: None,
            billing_descriptor: None,
            tokenization: None,
            partner_merchant_identifier_details: None,
            feature_metadata: None,
            installment_details: None,
            is_account_funded_transaction: None,
            recipient_details: None,
            business_country: None,
            connector_intent_metadata: None,
            enable_avs_check: None,
            enable_account_name_verification: None,
            router_notification_url: None,
        }
    }

    fn authorize_flow(request: PaymentsAuthorizeData) -> CurrentFlowInfo {
        CurrentFlowInfo::Authorize {
            auth_type: enums::AuthenticationType::NoThreeDs,
            request_data: Box::new(request),
            connector_meta_data: None,
        }
    }

    fn complete_authorize_data(
        connector_meta: Option<serde_json::Value>,
        metadata: Option<serde_json::Value>,
    ) -> CompleteAuthorizeData {
        CompleteAuthorizeData {
            payment_method_data: Some(PaymentMethodData::Card(card())),
            amount: 10_000,
            email: None,
            currency: enums::Currency::USD,
            confirm: true,
            statement_descriptor_suffix: None,
            capture_method: Some(enums::CaptureMethod::Automatic),
            setup_future_usage: None,
            mandate_id: None,
            off_session: None,
            setup_mandate_details: None,
            redirect_response: None,
            browser_info: None,
            connector_transaction_id: Some(ORDER_ID.to_string()),
            connector_meta,
            complete_authorize_url: None,
            metadata,
            customer_acceptance: None,
            request_incremental_authorization: false,
            authentication_data: None,
            payment_method_type: None,
            minor_amount: MinorUnit::new(10_000),
            merchant_account_id: None,
            merchant_config_currency: None,
            threeds_method_comp_ind: None,
            is_stored_credential: None,
            tokenization: None,
            router_return_url: None,
            merchant_order_reference_id: None,
            is_account_funded_transaction: None,
            recipient_details: None,
            business_country: None,
            connector_intent_metadata: None,
            order_id: None,
            force_3ds_challenge: None,
            enable_overcapture: None,
            customer_id: None,
            billing_descriptor: None,
            payment_channel: None,
            enable_partial_authorization: None,
            order_details: None,
            feature_metadata: None,
            enable_account_name_verification: None,
        }
    }

    fn complete_authorize_flow(request: CompleteAuthorizeData) -> CurrentFlowInfo {
        CurrentFlowInfo::CompleteAuthorize {
            auth_type: enums::AuthenticationType::NoThreeDs,
            request_data: Box::new(request),
            payment_method: Some(enums::PaymentMethod::Card),
        }
    }

    fn paypal_meta(card_flow: Option<PaypalCardFlow>) -> serde_json::Value {
        serde_json::to_value(PaypalMeta {
            authorize_id: None,
            capture_id: None,
            incremental_authorization_id: None,
            psync_flow: PaypalPaymentIntent::Authenticate,
            next_action: None,
            order_id: None,
            card_flow,
        })
        .unwrap()
    }

    #[test]
    fn the_hooks_are_off_without_the_selector() {
        let paypal = Paypal::new();
        let flow = authorize_flow(authorize_data(PaymentMethodData::Card(card()), None));
        assert!(!paypal.is_order_create_flow_required(flow.clone()));
        assert!(!paypal.is_pre_authentication_flow_required(flow));

        let other = authorize_flow(authorize_data(
            PaymentMethodData::Card(card()),
            metadata(json!({"paypal_card_flow": "acdc"})),
        ));
        assert!(!paypal.is_order_create_flow_required(other.clone()));
        assert!(!paypal.is_pre_authentication_flow_required(other));
    }

    #[test]
    fn the_hooks_are_on_for_a_card_with_the_selector() {
        let paypal = Paypal::new();
        let flow = authorize_flow(authorize_data(
            PaymentMethodData::Card(card()),
            bcdc_metadata(),
        ));
        assert!(paypal.is_order_create_flow_required(flow.clone()));
        assert!(paypal.is_pre_authentication_flow_required(flow));
    }

    #[test]
    fn the_hooks_are_off_for_a_wallet_even_with_the_selector() {
        let paypal = Paypal::new();
        let wallet = PaymentMethodData::Wallet(WalletData::PaypalRedirect(
            hyperswitch_domain_models::payment_method_data::PaypalRedirection {
                email: None,
                payer_id: None,
            },
        ));
        let flow = authorize_flow(authorize_data(wallet, bcdc_metadata()));
        assert!(!paypal.is_order_create_flow_required(flow.clone()));
        assert!(!paypal.is_pre_authentication_flow_required(flow));
    }

    #[test]
    fn the_hooks_ignore_the_other_flows() {
        let paypal = Paypal::new();
        let flow = complete_authorize_flow(complete_authorize_data(None, bcdc_metadata()));
        assert!(!paypal.is_order_create_flow_required(flow.clone()));
        assert!(!paypal.is_pre_authentication_flow_required(flow));
    }

    #[test]
    fn the_post_authentication_check_stays_for_acdc_and_is_skipped_for_bcdc() {
        let paypal = Paypal::new();
        // ACDC: no marker, no selector.
        assert!(
            paypal.is_post_authentication_flow_required(complete_authorize_flow(
                complete_authorize_data(Some(paypal_meta(None)), None)
            ))
        );
        // BCDC: the marker stored with the pre authentication response.
        assert!(
            !paypal.is_post_authentication_flow_required(complete_authorize_flow(
                complete_authorize_data(Some(paypal_meta(Some(PaypalCardFlow::Bcdc))), None)
            ))
        );
        // The selector alone never skips the check: ACDC payments can carry the metadata key.
        assert!(
            paypal.is_post_authentication_flow_required(complete_authorize_flow(
                complete_authorize_data(None, bcdc_metadata())
            ))
        );
    }

    #[test]
    fn the_marker_is_not_written_for_acdc_metadata() {
        assert!(!paypal_meta(None)
            .as_object()
            .unwrap()
            .contains_key("card_flow"));
        assert_eq!(paypal_meta(Some(PaypalCardFlow::Bcdc))["card_flow"], "bcdc");
    }

    fn create_order_data(capture_method: enums::CaptureMethod) -> CreateOrderRequestData {
        CreateOrderRequestData {
            minor_amount: MinorUnit::new(10_000),
            currency: enums::Currency::USD,
            payment_method_data: None,
            order_details: None,
            webhook_url: None,
            payment_method_type: None,
            router_return_url: None,
            setup_mandate_details: None,
            capture_method: Some(capture_method),
        }
    }

    fn create_order_router_data(capture_method: enums::CaptureMethod) -> CreateOrderRouterData {
        let mut data = router_data(create_order_data(capture_method));
        data.connector_auth_type = ConnectorAuthType::BodyKey {
            api_key: Secret::new("secret".to_string()),
            key1: Secret::new("client".to_string()),
        };
        data
    }

    #[test]
    fn the_order_has_no_payment_source_and_asks_for_no_shipping() {
        let data = create_order_router_data(enums::CaptureMethod::Automatic);
        let request = PaypalBcdcOrderRequest::try_from((&data, amount_100())).unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "intent": "CAPTURE",
                "purchase_units": [{
                    "reference_id": "pay_1_1",
                    "invoice_id": "pay_1_1",
                    "amount": {"currency_code": "USD", "value": "100.00"}
                }],
                "application_context": {"shipping_preference": "NO_SHIPPING"}
            })
        );
    }

    #[test]
    fn the_order_intent_follows_the_capture_method() {
        let data = create_order_router_data(enums::CaptureMethod::Manual);
        let request = PaypalBcdcOrderRequest::try_from((&data, amount_100())).unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap()["intent"],
            "AUTHORIZE"
        );
    }

    #[test]
    fn the_order_is_not_created_for_a_card_that_would_be_vaulted() {
        let mut data = create_order_router_data(enums::CaptureMethod::Automatic);
        data.request.setup_mandate_details = Some(Default::default());
        assert!(PaypalBcdcOrderRequest::try_from((&data, amount_100())).is_err());
    }

    #[test]
    fn saving_the_card_for_off_session_is_rejected() {
        assert!(reject_bcdc_mandate(Some(enums::FutureUsage::OffSession)).is_err());
        assert!(reject_bcdc_mandate(Some(enums::FutureUsage::OnSession)).is_ok());
        assert!(reject_bcdc_mandate(None).is_ok());
    }

    fn pre_authenticate_router_data(
        metadata: Option<serde_json::Value>,
    ) -> PaymentsPreAuthenticateRouterData {
        let mut data = router_data(PaymentsPreAuthenticateData {
            payment_method_data: PaymentMethodData::Card(card()),
            order_id: Some(ORDER_ID.to_string()),
            amount: 10_000,
            email: Some(Email::try_from("jane@example.com".to_string()).unwrap()),
            capture_method: Some(enums::CaptureMethod::Automatic),
            currency: Some(enums::Currency::USD),
            payment_method_type: None,
            router_return_url: None,
            complete_authorize_url: Some(Secret::new("https://hs.example/complete".to_string())),
            browser_info: None,
            enrolled_for_3ds: false,
            customer_name: None,
            metadata: metadata.map(Secret::new),
            minor_amount: MinorUnit::new(10_000),
            webhook_url: None,
        });
        data.address = PaymentAddress::new(None, Some(billing()), None, None);
        data
    }

    #[test]
    fn the_confirmation_carries_the_card_the_billing_and_the_buyer() {
        let data = pre_authenticate_router_data(None);
        let request = PaypalBcdcConfirmRequest::try_from(&data).unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({"payment_source": {"card": {
                "number": "4032032941822931",
                "expiry": "2029-01",
                "security_code": "321",
                "name": "Jane Doe",
                "billing_address": {
                    "address_line_1": "Av Paulista 1000",
                    "address_line_2": "Apto 12",
                    "admin_area_1": "SP",
                    "admin_area_2": "Sao Paulo",
                    "postal_code": "01310-100",
                    "country_code": "BR"
                },
                "attributes": {"customer": {
                    "name": {"given_name": "Jane", "surname": "Doe"},
                    "email_address": "jane@example.com"
                }}
            }}})
        );
    }

    #[test]
    fn the_identity_document_needs_both_metadata_keys() {
        let both = pre_authenticate_router_data(Some(json!({
            "buyer_document_type": "CPF",
            "buyer_document_number": "390.533.447-05"
        })));
        let body =
            serde_json::to_value(PaypalBcdcConfirmRequest::try_from(&both).unwrap()).unwrap();
        assert_eq!(
            body["payment_source"]["card"]["attributes"]["customer"]["identity_document"],
            json!({"type": "CPF", "value": "390.533.447-05"})
        );

        for partial in [
            json!({"buyer_document_type": "CPF"}),
            json!({"buyer_document_number": "390.533.447-05"}),
            json!({"buyer_document_type": "CPF", "buyer_document_number": "  "}),
        ] {
            let data = pre_authenticate_router_data(Some(partial));
            let body =
                serde_json::to_value(PaypalBcdcConfirmRequest::try_from(&data).unwrap()).unwrap();
            assert!(body["payment_source"]["card"]["attributes"]["customer"]
                .get("identity_document")
                .is_none());
        }
    }

    #[test]
    fn the_confirmation_needs_the_billing_country() {
        let mut data = pre_authenticate_router_data(None);
        let mut billing = billing();
        billing.address.as_mut().unwrap().country = None;
        data.address = PaymentAddress::new(None, Some(billing), None, None);
        assert!(PaypalBcdcConfirmRequest::try_from(&data).is_err());
    }

    #[test]
    fn the_card_type_is_sent_for_credit_and_debit_and_omitted_when_unknown() {
        use storage_enums::PaymentMethodType::{Credit, Debit};
        let body = |pmt, card_type: Option<&str>| {
            let mut data = pre_authenticate_router_data(None);
            data.request.payment_method_type = pmt;
            if let PaymentMethodData::Card(card) = &mut data.request.payment_method_data {
                card.card_type = card_type.map(str::to_string);
            }
            serde_json::to_value(PaypalBcdcConfirmRequest::try_from(&data).unwrap()).unwrap()
                ["payment_source"]["card"]
                .get("type")
                .cloned()
        };
        assert_eq!(body(Some(Credit), None), Some(json!("CREDIT")));
        assert_eq!(body(Some(Debit), Some("credit")), Some(json!("DEBIT")));
        assert_eq!(body(None, Some("Debit")), Some(json!("DEBIT")));
        assert_eq!(body(None, Some(" CREDIT ")), Some(json!("CREDIT")));
        assert_eq!(body(None, None), None);
        assert_eq!(body(None, Some("prepaid")), None);
    }

    fn sync_data(connector_meta: Option<serde_json::Value>) -> PaymentsSyncRouterData {
        router_data(PaymentsSyncData {
            connector_transaction_id: ResponseId::ConnectorTransactionId(ORDER_ID.to_string()),
            encoded_data: None,
            capture_method: None,
            connector_meta,
            sync_type:
                hyperswitch_domain_models::router_request_types::SyncRequestType::SinglePaymentSync,
            mandate_id: None,
            payment_method_type: None,
            currency: enums::Currency::USD,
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
        })
    }

    /// `GET v2/checkout/orders/{id}` of a BCDC order that is waiting for 3DS.
    fn created_order() -> serde_json::Value {
        json!({
            "id": ORDER_ID,
            "intent": "CAPTURE",
            "status": "CREATED",
            "purchase_units": [{"reference_id": "pay_1_1", "invoice_id": "pay_1_1"}],
            "links": [
                {"href": "https://api.sandbox.paypal.com/v2/checkout/orders/5O190127TN364715T", "rel": "self", "method": "GET"},
                {"href": "https://www.sandbox.paypal.com/checkoutnow?token=5O190127TN364715T", "rel": "approve", "method": "GET"},
                {"href": "https://api.sandbox.paypal.com/v2/checkout/orders/5O190127TN364715T", "rel": "update", "method": "PATCH"},
                {"href": "https://api.sandbox.paypal.com/v2/checkout/orders/5O190127TN364715T/capture", "rel": "capture", "method": "POST"}
            ]
        })
    }

    fn sync(
        connector_meta: Option<serde_json::Value>,
    ) -> Result<PaymentsSyncRouterData, error_stack::Report<errors::ConnectorError>> {
        let response: PaypalSyncResponse = serde_json::from_value(created_order()).unwrap();
        assert!(matches!(
            response,
            PaypalSyncResponse::PaypalRedirectSyncResponse(_)
        ));
        PaymentsSyncRouterData::foreign_try_from((
            ResponseRouterData {
                response,
                data: sync_data(connector_meta),
                http_code: 200,
            },
            None,
        ))
    }

    #[test]
    fn a_bcdc_order_pending_3ds_syncs_as_authentication_pending() {
        let result = sync(Some(paypal_meta(Some(PaypalCardFlow::Bcdc)))).unwrap();
        assert_eq!(
            result.status,
            storage_enums::AttemptStatus::AuthenticationPending
        );
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_metadata,
                ..
            } => {
                assert!(matches!(
                    resource_id,
                    ResponseId::ConnectorTransactionId(id) if id == ORDER_ID
                ));
                assert!(redirection_data.is_none());
                assert_eq!(connector_metadata.unwrap()["card_flow"], "bcdc");
            }
            other => panic!("unexpected response {other:?}"),
        }
    }

    fn sync_order(
        order: serde_json::Value,
        status: storage_enums::AttemptStatus,
    ) -> PaymentsSyncRouterData {
        let response: PaypalSyncResponse = serde_json::from_value(order).unwrap();
        let mut data = sync_data(Some(paypal_meta(Some(PaypalCardFlow::Bcdc))));
        data.status = status;
        PaymentsSyncRouterData::foreign_try_from((
            ResponseRouterData {
                response,
                data,
                http_code: 200,
            },
            None,
        ))
        .unwrap()
    }

    #[test]
    fn a_settled_bcdc_order_syncs_as_charged_and_an_unsettled_approved_one_does_not() {
        let completed = sync_order(
            json!({
                "id": ORDER_ID, "intent": "CAPTURE", "status": "COMPLETED",
                "purchase_units": [{"reference_id": "pay_1_1", "invoice_id": "pay_1_1",
                    "payments": {"captures": [{
                        "id": "3C679366HH908993F", "status": "COMPLETED",
                        "amount": {"currency_code": "USD", "value": "100.00"}
                    }]}}],
                "payment_source": {"paypal": {"account_status": "UNVERIFIED"}}
            }),
            storage_enums::AttemptStatus::AuthenticationSuccessful,
        );
        assert_eq!(completed.status, storage_enums::AttemptStatus::Charged);

        let approved = sync_order(
            json!({
                "id": ORDER_ID, "intent": "CAPTURE", "status": "APPROVED",
                "purchase_units": [{"reference_id": "pay_1_1", "invoice_id": "pay_1_1"}],
                "links": [{"rel": "self", "href": "https://api.sandbox.paypal.com/v2/checkout/orders/x"}]
            }),
            storage_enums::AttemptStatus::AuthenticationSuccessful,
        );
        assert_eq!(
            approved.status,
            storage_enums::AttemptStatus::AuthenticationSuccessful
        );
        assert!(matches!(
            approved.response,
            Ok(PaymentsResponseData::TransactionResponse {
                redirection_data,
                ..
            }) if redirection_data.is_none()
        ));
    }

    #[test]
    fn a_redirect_sync_without_the_bcdc_marker_behaves_as_before() {
        // No payer-action link: the shared redirect conversion still errors for ACDC/wallets.
        assert!(sync(Some(paypal_meta(None))).is_err());
        assert!(sync(None).is_err());
    }

    fn confirm_response(body: serde_json::Value) -> PaypalBcdcConfirmResponse {
        serde_json::from_value(body).unwrap()
    }

    fn pre_authenticate_result(body: serde_json::Value) -> PaymentsPreAuthenticateRouterData {
        PaymentsPreAuthenticateRouterData::try_from(ResponseRouterData {
            response: confirm_response(body),
            data: pre_authenticate_router_data(None),
            http_code: 200,
        })
        .unwrap()
    }

    #[test]
    fn an_approved_order_continues_without_redirection() {
        // The guest payer data of PayPal is part of the real answer and must be tolerated.
        let result = pre_authenticate_result(json!({
            "id": ORDER_ID,
            "intent": "CAPTURE",
            "status": "APPROVED",
            "payment_source": {"paypal": {"account_status": "UNVERIFIED"}},
            "payer": {"email_address": "guest@example.com"}
        }));
        assert_eq!(
            result.status,
            storage_enums::AttemptStatus::AuthenticationSuccessful
        );
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_metadata,
                ..
            } => {
                assert!(matches!(
                    resource_id,
                    ResponseId::ConnectorTransactionId(id) if id == ORDER_ID
                ));
                assert!(redirection_data.is_none());
                let meta = connector_metadata.unwrap();
                assert_eq!(meta["card_flow"], "bcdc");
                // Synced as an order until the settle call stores the capture/authorization id.
                assert_eq!(meta["psync_flow"], "AUTHENTICATE");
                assert!(meta["capture_id"].is_null() && meta["authorize_id"].is_null());
            }
            other => panic!("unexpected response {other:?}"),
        }
    }

    #[test]
    fn an_order_that_needs_3ds_redirects_to_the_payer_action_link() {
        let result = pre_authenticate_result(json!({
            "id": ORDER_ID,
            "status": "PAYER_ACTION_REQUIRED",
            "links": [
                {"rel": "self", "href": "https://api.sandbox.paypal.com/v2/checkout/orders/5O190127TN364715T"},
                {"rel": "payer-action", "method": "GET",
                 "href": "https://www.sandbox.paypal.com/heliosnext/threeDS?action=verify&flow=3ds&cart_id=5O190127TN364715T"}
            ]
        }));
        assert_eq!(
            result.status,
            storage_enums::AttemptStatus::AuthenticationPending
        );
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_metadata,
                ..
            } => {
                assert!(matches!(
                    resource_id,
                    ResponseId::ConnectorTransactionId(id) if id == ORDER_ID
                ));
                match *redirection_data {
                    Some(RedirectForm::Form {
                        endpoint,
                        method,
                        form_fields,
                    }) => {
                        assert_eq!(
                            endpoint.peek(),
                            "https://www.sandbox.paypal.com/heliosnext/threeDS"
                        );
                        assert_eq!(method, Method::Get);
                        assert_eq!(form_fields["cart_id"].peek(), ORDER_ID);
                        assert_eq!(form_fields["flow"].peek(), "3ds");
                        assert_eq!(
                            form_fields["redirect_uri"].peek(),
                            "https://hs.example/complete"
                        );
                    }
                    other => panic!("unexpected redirection {other:?}"),
                }
                let meta = connector_metadata.unwrap();
                assert_eq!(meta["card_flow"], "bcdc");
                assert_eq!(meta["psync_flow"], "AUTHENTICATE");
            }
            other => panic!("unexpected response {other:?}"),
        }
    }

    #[test]
    fn a_3ds_order_without_the_payer_action_link_is_an_error() {
        let result = PaymentsPreAuthenticateRouterData::try_from(ResponseRouterData {
            response: confirm_response(json!({
                "id": ORDER_ID,
                "status": "PAYER_ACTION_REQUIRED",
                "links": [{"rel": "self", "href": "https://api.sandbox.paypal.com/v2/checkout/orders/x"}]
            })),
            data: pre_authenticate_router_data(None),
            http_code: 200,
        });
        assert!(result.is_err());
    }

    #[test]
    fn an_order_in_another_status_fails_the_payment() {
        let result = pre_authenticate_result(json!({"id": ORDER_ID, "status": "CREATED"}));
        assert_eq!(result.status, storage_enums::AttemptStatus::Failure);
        assert!(result.response.is_err());
    }

    #[test]
    fn the_create_order_response_gives_the_order_id() {
        let data = create_order_router_data(enums::CaptureMethod::Automatic);
        let result = CreateOrderRouterData::try_from(ResponseRouterData {
            response: serde_json::from_value::<PaypalBcdcOrderResponse>(
                json!({"id": ORDER_ID, "status": "CREATED", "links": []}),
            )
            .unwrap(),
            data,
            http_code: 201,
        })
        .unwrap();
        assert!(matches!(
            result.response,
            Ok(PaymentsResponseData::PaymentsCreateOrderResponse { order_id, session_token: None })
                if order_id == ORDER_ID
        ));
    }

    #[test]
    fn an_unprocessable_confirmation_is_mapped_from_the_order_error_shape() {
        let body = json!({
            "name": "UNPROCESSABLE_ENTITY",
            "message": "The requested action could not be performed, semantically incorrect, or failed business validation.",
            "debug_id": "abc123",
            "details": [{
                "issue": "MERCHANT_NOT_WHITELISTED",
                "description": "Merchant is not eligible for guest payment in this market"
            }]
        });
        let response = hyperswitch_interfaces::types::Response {
            headers: None,
            response: serde_json::to_vec(&body).unwrap().into(),
            status_code: 422,
        };
        let error = Paypal::new()
            .get_order_error_response(response, None)
            .unwrap();
        assert_eq!(error.status_code, 422);
        assert_eq!(error.code, "MERCHANT_NOT_WHITELISTED");
        assert_eq!(error.connector_transaction_id.as_deref(), Some("abc123"));
        assert!(error
            .reason
            .unwrap()
            .contains("Merchant is not eligible for guest payment in this market"));
    }

    #[test]
    fn the_settle_call_of_an_order_sends_an_empty_object() {
        assert_eq!(
            serde_json::to_value(PaypalEmptyRequest {}).unwrap(),
            json!({})
        );
    }

    fn acdc_router_data() -> PaymentsAuthorizeRouterData {
        let mut data = router_data(authorize_data(PaymentMethodData::Card(card()), None));
        data.connector_auth_type = ConnectorAuthType::BodyKey {
            api_key: Secret::new("secret".to_string()),
            key1: Secret::new("client".to_string()),
        };
        data.address = PaymentAddress::new(None, Some(billing()), None, None);
        data
    }

    #[test]
    fn a_card_without_the_selector_keeps_the_acdc_request() {
        let data = acdc_router_data();
        let router_data = PaypalRouterData::try_from((
            amount_100(),
            Some(
                utils::convert_amount(
                    &StringMajorUnitForConnector,
                    MinorUnit::zero(),
                    enums::Currency::USD,
                )
                .unwrap(),
            ),
            None,
            None,
            &data,
        ))
        .unwrap();
        let request = PaypalPaymentsRequest::try_from(&router_data).unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({
                "intent": "CAPTURE",
                "purchase_units": [{
                    "reference_id": "pay_1_1",
                    "invoice_id": "pay_1_1",
                    "custom_id": null,
                    "amount": {
                        "currency_code": "USD",
                        "value": "100.00",
                        "breakdown": {
                            "item_total": {"currency_code": "USD", "value": "100.00"},
                            "tax_total": null,
                            "shipping": {"currency_code": "USD", "value": "0.00"}
                        }
                    },
                    "shipping": {"address": null, "name": {"full_name": null}},
                    "items": [{
                        "name": "Payment for invoice pay_1_1",
                        "quantity": 1,
                        "unit_amount": {"currency_code": "USD", "value": "100.00"},
                        "tax": null
                    }]
                }],
                "payment_source": {"card": {
                    "billing_address": {
                        "address_line_1": "Av Paulista 1000",
                        "postal_code": "01310-100",
                        "country_code": "BR",
                        "admin_area_2": "Sao Paulo"
                    },
                    "expiry": "2029-01",
                    "name": "Jane Doe",
                    "number": "4032032941822931",
                    "security_code": "321",
                    "attributes": {"vault": null, "verification": null}
                }}
            })
        );
    }
}

#[cfg(test)]
mod webhook_registration_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use api_models::merchant_connector_webhook_management::{Scope, ScopeIdentifier};
    use common_utils::request::Method;
    use hyperswitch_domain_models::{
        router_data::AccessToken,
        router_request_types::merchant_connector_webhook_management::ConnectorWebhookRegisterRequest,
        router_response_types::merchant_connector_webhook_management::WebhookRegistrationOutcome,
        types::ConnectorWebhookRegisterRouterData,
    };
    use hyperswitch_interfaces::{
        api::ConnectorSpecifications,
        configs::Connectors,
        types::{ConnectorWebhookRegisterType, Response},
    };
    use serde_json::json;

    use super::{external_refund_sync_tests::router_data, *};
    use crate::connectors::Paypal;

    const WEBHOOK_URL: &str =
        "https://sandbox.hyperswitch.io/webhooks/merchant_1711472421/mca_Vb7nQ2kRtY5sLp9X";
    const WEBHOOK_ID: &str = "0EH40505U7160970P";
    const ACCESS_TOKEN: &str = "A21AAFEpH4PsADK7qSS7pSRsgzfENtu-Q1ysgEDVDESseMHBYXVJYE8ovjj68elIDy8nF26AwPhfXTIeWAZHSLIsQkSYz9ifg";

    fn connectors() -> Connectors {
        let mut connectors = Connectors::default();
        connectors.paypal.base_url = "https://api-m.sandbox.paypal.com/".to_string();
        connectors
    }

    fn register_data() -> ConnectorWebhookRegisterRouterData {
        let mut data = router_data(ConnectorWebhookRegisterRequest {
            scope: ScopeIdentifier::NotSpecific,
            webhook_url: Secret::new(Url::parse(WEBHOOK_URL).unwrap()),
            base_url: Url::parse("https://api-m.sandbox.paypal.com/v1/notifications/webhooks")
                .unwrap(),
        });
        data.connector_auth_type = ConnectorAuthType::BodyKey {
            api_key: Secret::new(
                "EGnHDxD_qRPdaLdZz8iCr8N7_MzF-YHPTkjs6NKYQvQSBngp4PTTVWkPZRbL".into(),
            ),
            key1: Secret::new(
                "AYSq3RDGsmBLJE-otTkBtM-jBRd1TCQwFf9RGfwddNXWz0uFU9ztymylOhRS".into(),
            ),
        };
        data.access_token = Some(AccessToken {
            token: Secret::new(ACCESS_TOKEN.to_string()),
            expires: 32400,
        });
        data
    }

    fn response(body: &str, status_code: u16) -> Response {
        Response {
            headers: None,
            response: bytes::Bytes::from(body.to_owned()),
            status_code,
        }
    }

    #[test]
    fn the_webhook_is_created_at_paypals_webhooks_api() {
        assert_eq!(
            Paypal::new()
                .get_webhook_registration_plan(&Scope::NotSpecific, &connectors())
                .unwrap(),
            vec![(
                ScopeIdentifier::NotSpecific,
                "https://api-m.sandbox.paypal.com/v1/notifications/webhooks".to_string()
            )]
        );
        assert!(Paypal::new()
            .get_webhook_registration_plan(
                &Scope::PaymentMethodTypes(vec![common_enums::PaymentMethodType::Paypal]),
                &connectors()
            )
            .is_err());
    }

    #[test]
    fn partner_credentials_are_refused_before_any_webhook_is_created() {
        let mut data = register_data();
        data.connector_auth_type = ConnectorAuthType::SignatureKey {
            api_key: Secret::new("partner-secret".into()),
            key1: Secret::new("partner-client".into()),
            api_secret: Secret::new("MERCHANTPAYERID".into()),
        };
        let error =
            ConnectorWebhookRegisterType::get_request_body(Paypal::new(), &data, &connectors())
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::NotSupported { .. }
        ));
        assert!(
            ConnectorWebhookRegisterType::build_request(Paypal::new(), &data, &connectors())
                .is_err()
        );
    }

    #[test]
    fn the_request_subscribes_exactly_the_four_dispute_events() {
        let data = register_data();
        let request =
            ConnectorWebhookRegisterType::build_request(Paypal::new(), &data, &connectors())
                .unwrap()
                .unwrap();
        assert_eq!(
            request.url,
            "https://api-m.sandbox.paypal.com/v1/notifications/webhooks"
        );
        assert_eq!(request.method, Method::Post);

        let body =
            ConnectorWebhookRegisterType::get_request_body(Paypal::new(), &data, &connectors())
                .unwrap()
                .get_inner_value()
                .expose();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            json!({
                "url": WEBHOOK_URL,
                "event_types": [
                    {"name": "CUSTOMER.DISPUTE.CREATED"},
                    {"name": "CUSTOMER.DISPUTE.UPDATED"},
                    {"name": "CUSTOMER.DISPUTE.RESOLVED"},
                    {"name": "RISK.DISPUTE.CREATED"}
                ]
            })
        );
    }

    #[test]
    fn the_request_uses_the_access_token_and_no_shared_request_id() {
        let headers: Vec<(String, String)> = ConnectorWebhookRegisterType::get_headers(
            Paypal::new(),
            &register_data(),
            &connectors(),
        )
        .unwrap()
        .into_iter()
        .map(|(name, value)| (name, value.into_inner()))
        .collect();
        assert!(headers.contains(&("Content-Type".to_string(), "application/json".to_string())));
        assert!(headers.contains(&(
            "Authorization".to_string(),
            format!("Bearer {ACCESS_TOKEN}")
        )));
        assert!(!headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("PayPal-Request-Id")));

        let mut without_token = register_data();
        without_token.access_token = None;
        assert!(ConnectorWebhookRegisterType::get_headers(
            Paypal::new(),
            &without_token,
            &connectors()
        )
        .is_err());
    }

    #[test]
    fn a_created_webhook_keeps_its_id_as_the_verification_secret() {
        // `POST /v1/notifications/webhooks` response, shaped as in PayPal's Webhooks API reference.
        let body = json!({
            "id": WEBHOOK_ID,
            "url": WEBHOOK_URL,
            "event_types": [
                {"name": "CUSTOMER.DISPUTE.CREATED", "description": "A customer dispute is created."},
                {"name": "CUSTOMER.DISPUTE.UPDATED", "description": "A customer dispute is updated."},
                {"name": "CUSTOMER.DISPUTE.RESOLVED", "description": "A customer dispute is resolved."},
                {"name": "RISK.DISPUTE.CREATED", "description": "A risk dispute is created."}
            ],
            "links": [
                {"href": format!("https://api-m.sandbox.paypal.com/v1/notifications/webhooks/{WEBHOOK_ID}"), "rel": "self", "method": "GET"},
                {"href": format!("https://api-m.sandbox.paypal.com/v1/notifications/webhooks/{WEBHOOK_ID}"), "rel": "update", "method": "PATCH"},
                {"href": format!("https://api-m.sandbox.paypal.com/v1/notifications/webhooks/{WEBHOOK_ID}"), "rel": "delete", "method": "DELETE"}
            ]
        })
        .to_string();
        let data = ConnectorWebhookRegisterType::handle_response(
            Paypal::new(),
            &register_data(),
            None,
            response(&body, 201),
        )
        .unwrap();
        let registered = data.response.clone().unwrap();
        assert_eq!(
            registered.status,
            common_enums::WebhookRegistrationStatus::Success
        );
        assert_eq!(registered.connector_webhook_id.as_deref(), Some(WEBHOOK_ID));

        let outcome = WebhookRegistrationOutcome::from_connector_response(
            ScopeIdentifier::NotSpecific,
            data.response,
        );
        assert_eq!(outcome.webhook_secret.unwrap().expose(), WEBHOOK_ID);
        assert_eq!(
            outcome.result.connector_webhook_id.as_deref(),
            Some(WEBHOOK_ID)
        );
        assert!(outcome.result.error.is_none());
        assert!(outcome.metadata.is_none());
    }

    #[test]
    fn an_existing_webhook_url_fails_the_registration_with_paypals_code_and_message() {
        let body = r#"{"name":"WEBHOOK_URL_ALREADY_EXISTS","message":"Webhook URL already exists","debug_id":"f3c2b1a0e9d87","links":[{"href":"https://developer.paypal.com/docs/api/webhooks/v1/#error-WEBHOOK_URL_ALREADY_EXISTS","rel":"information_link"}]}"#;
        let error = ConnectorWebhookRegisterType::get_error_response(
            Paypal::new(),
            response(body, 400),
            None,
        )
        .unwrap();
        assert_eq!(error.code, "WEBHOOK_URL_ALREADY_EXISTS");
        assert_eq!(error.message, "Webhook URL already exists");
        assert_eq!(error.status_code, 400);

        let outcome = WebhookRegistrationOutcome::from_connector_response(
            ScopeIdentifier::NotSpecific,
            Err(error),
        );
        assert_eq!(
            outcome.result.status,
            common_enums::WebhookRegistrationStatus::Failure
        );
        let failure = outcome.result.error.unwrap();
        assert_eq!(failure.code, "WEBHOOK_URL_ALREADY_EXISTS");
        assert_eq!(failure.message, "Webhook URL already exists");
        assert!(outcome.webhook_secret.is_none());
    }

    #[test]
    fn a_webhook_limit_error_keeps_its_code() {
        let body = r#"{"name":"WEBHOOK_NUMBER_LIMIT_EXCEEDED","message":"Maximum number of webhooks exceeded","debug_id":"a1b2c3d4e5f60"}"#;
        let error = ConnectorWebhookRegisterType::get_error_response(
            Paypal::new(),
            response(body, 400),
            None,
        )
        .unwrap();
        assert_eq!(error.code, "WEBHOOK_NUMBER_LIMIT_EXCEEDED");
        assert_eq!(error.message, "Maximum number of webhooks exceeded");
    }

    #[test]
    fn authentication_and_permission_errors_keep_paypals_code() {
        for (status, body, code) in [
            (
                401u16,
                r#"{"name":"AUTHENTICATION_FAILURE","message":"Authentication failed due to invalid authentication credentials or a missing Authorization header.","links":[{"href":"https://developer.paypal.com/docs/api/overview/#error","rel":"information_link"}]}"#,
                "AUTHENTICATION_FAILURE",
            ),
            (
                403,
                r#"{"name":"NOT_AUTHORIZED","message":"Authorization failed due to insufficient permissions.","debug_id":"f0e5b1c1d2a3","details":[{"issue":"PERMISSION_DENIED","description":"You do not have permission to access or perform operations on this resource."}]}"#,
                "NOT_AUTHORIZED",
            ),
        ] {
            let error = ConnectorWebhookRegisterType::get_error_response(
                Paypal::new(),
                response(body, status),
                None,
            )
            .unwrap();
            assert_eq!(error.code, code);
            assert_eq!(error.status_code, status);
        }
    }
}
