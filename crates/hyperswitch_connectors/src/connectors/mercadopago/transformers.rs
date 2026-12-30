use std::collections::HashMap;

use common_enums::enums;
use common_utils::{
    pii::SecretSerdeValue,
    request::Method,
    types::{FloatMajorUnit, FloatMajorUnitForConnector},
};
use hyperswitch_domain_models::{
    payment_method_data::{PaymentMethodData, WalletData},
    router_data::{
        AdditionalPaymentMethodConnectorResponse, ConnectorAuthType, ConnectorReportedActivity,
        ConnectorReportedDispute, ConnectorReportedRefund, ConnectorResponseData, ErrorResponse,
        RouterData,
    },
    router_flow_types::{
        payments::{Authorize, PSync, PaymentMethodToken},
        refunds::{Execute, RSync},
    },
    router_request_types::{PaymentsAuthorizeData, PaymentsSyncData, ResponseId},
    router_response_types::{PaymentsResponseData, RedirectForm, RefundsResponseData},
    types::{
        PaymentsAuthorizeRouterData, PaymentsCaptureRouterData, PaymentsSyncRouterData,
        RefundsRouterData, TokenizationRouterData,
    },
};
use hyperswitch_interfaces::errors;
use hyperswitch_masking::{PeekInterface, Secret};
use serde::{de::Deserialize as DeDeserialize, Deserialize, Serialize};

use crate::{
    types::{RefundsResponseRouterData, ResponseRouterData},
    utils::{self, PaymentsAuthorizeRequestData as _, RouterData as _},
};

pub(super) const MAX_APPLICATION_FEE_RATIO: f64 = 0.007;

/// Longest card charge `description` sent, in characters. The Payments API documents no limit
/// for it; 150 is the limit the Orders API documents for its own `description` (see
/// `orders.rs`). It is a conservative bound, so that a long merchant text cannot turn a card
/// charge that went through while the description was dropped into a rejection.
const MAX_CARD_DESCRIPTION_CHARS: usize = 150;

pub struct MercadopagoRouterData<T> {
    pub amount: FloatMajorUnit,
    pub router_data: T,
}

impl<T> From<(FloatMajorUnit, T)> for MercadopagoRouterData<T> {
    fn from((amount, item): (FloatMajorUnit, T)) -> Self {
        Self {
            amount,
            router_data: item,
        }
    }
}

pub struct MercadopagoAuthType {
    /// Access token for API calls (Bearer token)
    pub(super) api_key: Secret<String>,
}

impl TryFrom<&ConnectorAuthType> for MercadopagoAuthType {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth_type {
            ConnectorAuthType::HeaderKey { api_key } => Ok(Self {
                api_key: api_key.to_owned(),
            }),
            _ => Err(errors::ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

// ============================================================================
// Metadata Structure - Custom fields for MercadoPago payments
// ============================================================================

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct MercadopagoPayerInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zip_code: Option<Secret<String>>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct MercadopagoItemInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
    /// When the purchased service happens (for lodging, the check-in). Either a date
    /// (`2026-12-20`, sent as noon UTC that day) or a date-time with its offset
    /// (`2026-12-20T00:00:00.000Z`); see `normalize_event_date`. Without a usable value the
    /// request timestamp is sent, as before.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub event_date: Option<String>,
    /// Who uses the purchased service (for lodging, the guest). Without it the payer is sent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient"
    )]
    pub passenger: Option<MercadopagoPassenger>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct MercadopagoMetadata {
    /// Payment method ID from Mercado Pago (visa, master, amex, naranja, cabal, etc.)
    pub payment_method_id: Option<String>,
    /// Issuer ID from Mercado Pago (bank that issued the card)
    pub issuer_id: Option<String>,
    /// Number of installments (1 = single payment, 3, 6, 12, etc.)
    pub installments: Option<i32>,
    /// Payer identification type (DNI, CPF, CUIT, CUIL, RUT, CC, CE, etc.)
    pub identification_type: Option<String>,
    /// Payer identification number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identification_number: Option<Secret<String>>,
    /// Additional payer information for anti-fraud
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<MercadopagoPayerInfo>,
    /// Item information for anti-fraud
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<MercadopagoItemInfo>,
    /// Device ID from Mercado Pago SDK for anti-fraud (X-meli-session-id header)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Secret<String>>,
    /// Marketplace commission — absolute amount in the transaction currency
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_fee: Option<f64>,
    /// Mercado Pago QR mode: `dynamic` (default) or `hybrid`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr_mode: Option<String>,
    /// Checkout Pro (hosted checkout) options
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkout_pro: Option<MercadopagoCheckoutProOptions>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct MercadopagoCheckoutProOptions {
    /// true = approve/reject only, no intermediate states (disables offline methods)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_mode: Option<bool>,
    /// Maximum installments offered in the hosted checkout
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installments: Option<i32>,
    /// Payment types to exclude in the hosted checkout (e.g. "ticket" for cash)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_payment_types: Option<Vec<String>>,
}

impl TryFrom<&Option<SecretSerdeValue>> for MercadopagoMetadata {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(meta_data: &Option<SecretSerdeValue>) -> Result<Self, Self::Error> {
        match meta_data {
            Some(metadata) => {
                let json_value = metadata.peek().clone();
                serde_json::from_value::<Self>(json_value).map_err(|_| {
                    errors::ConnectorError::InvalidConnectorConfig {
                        config: "frm_metadata",
                    }
                    .into()
                })
            }
            None => Ok(Self::default()),
        }
    }
}

/// Key of the connector-scoped object inside the payment metadata.
const MERCADOPAGO_METADATA_SCOPE: &str = "mercadopago";

impl MercadopagoMetadata {
    /// Resolves each key as `metadata.mercadopago.*`, then flat `metadata.*`, then the
    /// same two lookups in `frm_metadata`.
    pub(super) fn resolve(
        request_metadata: Option<&serde_json::Value>,
        frm_metadata: &Option<SecretSerdeValue>,
        config: &'static str,
    ) -> Result<Self, error_stack::Report<errors::ConnectorError>> {
        let merged = utils::merge_connector_scoped_metadata(
            MERCADOPAGO_METADATA_SCOPE,
            &[frm_metadata.as_ref().map(|m| m.peek()), request_metadata],
        );
        match merged {
            Some(value) => serde_json::from_value::<Self>(value)
                .map_err(|_| errors::ConnectorError::InvalidConnectorConfig { config }.into()),
            None => Ok(Self::default()),
        }
    }

    /// Resolves only `device_id`, with the precedence of [`Self::resolve`]. Reading the key
    /// alone (instead of the whole metadata) keeps the anti-fraud session header from being
    /// dropped by an unrelated key of an unexpected type.
    pub(super) fn resolve_device_id(
        request_metadata: Option<&serde_json::Value>,
        frm_metadata: &Option<SecretSerdeValue>,
    ) -> Option<Secret<String>> {
        let merged = utils::merge_connector_scoped_metadata(
            MERCADOPAGO_METADATA_SCOPE,
            &[frm_metadata.as_ref().map(|m| m.peek()), request_metadata],
        )?;
        merged
            .get("device_id")
            .and_then(serde_json::Value::as_str)
            .map(|device_id| Secret::new(device_id.to_string()))
    }
}

/// Reads an optional value and treats one of an unexpected shape as absent. Used for keys that
/// were ignored before the connector read them, so reading them can never turn a charge that
/// used to go through into a configuration error.
fn deserialize_lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value: Option<serde_json::Value> = DeDeserialize::deserialize(deserializer)?;
    Ok(value.and_then(|value| serde_json::from_value(value).ok()))
}

/// Same encoding as `common_utils::date_time::date_as_yyyymmddthhmmssmmmz` (ISO 8601 with
/// milliseconds, `2026-12-20T12:00:00.000Z`), the request-timestamp format Mercado Pago
/// already accepts for `event_date`. That function only formats the current time, so its
/// configuration is mirrored here to format a given one.
const EVENT_DATE_FORMAT: time::format_description::well_known::iso8601::EncodedConfig =
    time::format_description::well_known::iso8601::Config::DEFAULT
        .set_time_precision(
            time::format_description::well_known::iso8601::TimePrecision::Second {
                decimal_digits: std::num::NonZeroU8::new(3),
            },
        )
        .encode();

/// `item.event_date` as Mercado Pago gets it, in the request-timestamp format.
///
/// - A date alone (`2026-12-20`, how api2 sends the check-in) becomes noon UTC that day:
///   noon UTC is still the same calendar day in every time zone of the Americas.
/// - A date-time with an offset (RFC 3339 or ISO 8601) keeps its instant, written in UTC and
///   cut to milliseconds (the format rounds, so `59.9999` would otherwise become `60.000`).
/// - Anything else is `None`, so the caller sends the request timestamp as before.
fn normalize_event_date(value: &str) -> Option<String> {
    use time::format_description::well_known::{Iso8601, Rfc3339};

    let value = value.trim();
    let date_time = time::Date::parse(
        value,
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()
    .and_then(|date| date.with_hms(12, 0, 0).ok())
    .map(time::PrimitiveDateTime::assume_utc)
    .or_else(|| time::OffsetDateTime::parse(value, &Rfc3339).ok())
    .or_else(|| time::OffsetDateTime::parse(value, &Iso8601::PARSING).ok())?
    .to_offset(time::UtcOffset::UTC);
    date_time
        .replace_millisecond(date_time.millisecond())
        .ok()?
        .format(&Iso8601::<EVENT_DATE_FORMAT>)
        .ok()
}

impl TryFrom<&Option<serde_json::Value>> for MercadopagoMetadata {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(meta_data: &Option<serde_json::Value>) -> Result<Self, Self::Error> {
        match meta_data {
            Some(metadata) => serde_json::from_value::<Self>(metadata.clone()).map_err(|_e| {
                errors::ConnectorError::InvalidConnectorConfig { config: "metadata" }.into()
            }),
            None => Ok(Self::default()),
        }
    }
}

// ============================================================================
// Tokenization Types - POST /v1/card_tokens
// ============================================================================

#[derive(Debug, Serialize)]
pub struct MercadopagoCardholderIdentification {
    #[serde(rename = "type")]
    pub id_type: String,
    pub number: Secret<String>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoCardholder {
    pub name: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identification: Option<MercadopagoCardholderIdentification>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoTokenRequest {
    pub card_number: cards::CardNumber,
    pub expiration_month: Secret<String>,
    pub expiration_year: Secret<String>,
    pub security_code: Secret<String>,
    pub cardholder: MercadopagoCardholder,
}

impl TryFrom<&TokenizationRouterData> for MercadopagoTokenRequest {
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(item: &TokenizationRouterData) -> Result<Self, Self::Error> {
        match &item.request.payment_method_data {
            PaymentMethodData::Card(card) => {
                // Get metadata from frm_metadata field in RouterData
                // This is a workaround since PaymentMethodTokenizationData doesn't have metadata field
                // User should pass MercadoPago metadata in frm_metadata of the payment request
                let metadata =
                    MercadopagoMetadata::resolve(None, &item.frm_metadata, "frm_metadata")?;

                // "APRO" is the cardholder name Mercado Pago's SANDBOX reads as "approve this
                // payment". It is not replaced by the billing or payer name: api2 reaches this
                // with cards stored without a holder, and what those charges send is api2's
                // decision, not this connector's.
                let cardholder_name = card
                    .card_holder_name
                    .clone()
                    .unwrap_or_else(|| Secret::new("APRO".to_string()));

                // Build identification for cardholder if provided in metadata
                let identification =
                    match (metadata.identification_type, metadata.identification_number) {
                        (Some(id_type), Some(id_number)) => {
                            Some(MercadopagoCardholderIdentification {
                                id_type,
                                number: id_number,
                            })
                        }
                        _ => None,
                    };

                Ok(Self {
                    card_number: card.card_number.clone(),
                    expiration_month: card.card_exp_month.clone(),
                    expiration_year: card.card_exp_year.clone(),
                    security_code: card.card_cvc.clone(),
                    cardholder: MercadopagoCardholder {
                        name: cardholder_name,
                        identification,
                    },
                })
            }
            _ => Err(errors::ConnectorError::NotImplemented(
                "Payment method not supported for MercadoPago tokenization".to_string(),
            )
            .into()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MercadopagoTokenResponse {
    pub id: String,
    pub status: Option<String>,
    pub first_six_digits: Option<String>,
    pub last_four_digits: Option<String>,
    pub expiration_month: Option<i32>,
    pub expiration_year: Option<i32>,
}

impl<T>
    TryFrom<
        ResponseRouterData<PaymentMethodToken, MercadopagoTokenResponse, T, PaymentsResponseData>,
    > for RouterData<PaymentMethodToken, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;
    fn try_from(
        item: ResponseRouterData<
            PaymentMethodToken,
            MercadopagoTokenResponse,
            T,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(PaymentsResponseData::TokenizationResponse {
                token: item.response.id,
            }),
            ..item.data
        })
    }
}

// ============================================================================
// Payment Request Types
// ============================================================================

#[derive(Debug, Serialize)]
pub struct MercadopagoPayer {
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identification: Option<MercadopagoIdentification>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoIdentification {
    #[serde(rename = "type")]
    pub id_type: Option<String>,
    pub number: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoAdditionalInfoPayerPhone {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoAdditionalInfoPayerAddress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub street_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zip_code: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoAdditionalInfoPayer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<MercadopagoAdditionalInfoPayerPhone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<MercadopagoAdditionalInfoPayerAddress>,
}

/// `category_descriptor.passenger` of Mercado Pago's industry data: the traveller or the guest.
/// Read from `metadata.item.passenger` with this same shape.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MercadopagoPassenger {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identification: Option<MercadopagoPassengerIdentification>,
}

impl MercadopagoPassenger {
    fn is_empty(&self) -> bool {
        self.first_name.is_none() && self.last_name.is_none() && self.identification.is_none()
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MercadopagoPassengerIdentification {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub id_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<Secret<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MercadopagoCategoryDescriptor {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passenger: Option<MercadopagoPassenger>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoAdditionalInfoItem {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
    pub quantity: i32,
    pub unit_price: FloatMajorUnit,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_descriptor: Option<MercadopagoCategoryDescriptor>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoAdditionalInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<MercadopagoAdditionalInfoPayer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<MercadopagoAdditionalInfoItem>>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoPaymentsRequest {
    pub transaction_amount: FloatMajorUnit,
    pub token: Secret<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub installments: i32,
    pub payment_method_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_id: Option<i64>,
    pub payer: MercadopagoPayer,
    pub capture: bool,
    pub external_reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_mode: Option<bool>,
    /// `"optional"` asks Mercado Pago to run 3D Secure when the issuer requires it; absent
    /// keeps the legacy (no 3DS) wire request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub three_d_secure_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additional_info: Option<MercadopagoAdditionalInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_fee: Option<f64>,
}

fn derive_credit_payment_method_id(payment_method_data: &PaymentMethodData) -> Option<String> {
    let PaymentMethodData::Card(card) = payment_method_data else {
        return None;
    };
    if !card.card_type.as_deref()?.eq_ignore_ascii_case("credit") {
        return None;
    }
    match card.card_network.as_ref()? {
        enums::CardNetwork::Visa => Some("visa".to_string()),
        enums::CardNetwork::Mastercard => Some("master".to_string()),
        enums::CardNetwork::AmericanExpress => Some("amex".to_string()),
        _ => None,
    }
}

/// Value of `three_d_secure_mode` that asks Mercado Pago to run 3DS when needed.
const THREE_D_SECURE_MODE_OPTIONAL: &str = "optional";

/// Returns `(three_d_secure_mode, binary_mode)` for a card payment.
///
/// Mercado Pago only runs 3DS with `capture=true` and `binary_mode=false` (a challenge leaves
/// the payment `pending` until the buyer finishes it, which binary mode forbids). A manual
/// capture therefore keeps today's request even for a 3DS attempt: MP does not support 3DS
/// with `capture=false`.
fn three_d_secure_fields(is_three_ds: bool, capture: bool) -> (Option<&'static str>, bool) {
    if is_three_ds && capture {
        (Some(THREE_D_SECURE_MODE_OPTIONAL), false)
    } else {
        (None, true)
    }
}

impl TryFrom<&MercadopagoRouterData<&PaymentsAuthorizeRouterData>> for MercadopagoPaymentsRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &MercadopagoRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let router_data = item.router_data;

        // Get token from payment_method_token (generated in tokenization step)
        let token = match router_data.get_payment_method_token()? {
            hyperswitch_domain_models::router_data::PaymentMethodToken::Token(t) => {
                Secret::new(t.peek().to_string())
            }
            _ => {
                return Err(errors::ConnectorError::MissingRequiredField {
                    field_name: "payment_method_token".into(),
                }
                .into())
            }
        };

        // Get metadata with MercadoPago-specific fields
        // Lookup order per key: metadata.mercadopago.*, flat metadata.*, then frm_metadata
        let metadata = MercadopagoMetadata::resolve(
            router_data.request.metadata.as_ref(),
            &router_data.frm_metadata,
            "metadata",
        )?;

        // payment_method_id is required
        // When absent, credit cards of the networks Mercado Pago names after the network
        // can be derived; debit and local brands are never guessed.
        let payment_method_id = metadata
            .payment_method_id
            .or_else(|| derive_credit_payment_method_id(&router_data.request.payment_method_data))
            .ok_or(errors::ConnectorError::MissingRequiredField {
                field_name: "metadata.payment_method_id".into(),
            })?;

        let issuer_id = metadata
            .issuer_id
            .as_ref()
            .and_then(|id| id.parse::<i64>().ok());

        let installments = metadata.installments.unwrap_or(1);

        let transaction_amount = item.amount;

        let capture = matches!(
            router_data.request.capture_method,
            Some(enums::CaptureMethod::Automatic) | None
        );

        // Try to get email from request first, then fallback to billing
        let payer_email = router_data
            .request
            .email
            .as_ref()
            .map(|e| e.peek().to_string())
            .or_else(|| {
                router_data
                    .get_optional_billing_email()
                    .map(|e| e.peek().to_string())
            });

        let payer_first_name = router_data
            .get_optional_billing_first_name()
            .map(|n| n.peek().to_string());

        let payer_last_name = router_data
            .get_optional_billing_last_name()
            .map(|n| n.peek().to_string());

        // Filter out localhost URLs for notification_url (Mercado Pago requires public URLs)
        let notification_url = router_data
            .request
            .webhook_url
            .as_ref()
            .filter(|url| !url.contains("localhost") && !url.contains("127.0.0.1"))
            .cloned();

        // Build payer identification from metadata
        let payer_identification = match (
            &metadata.identification_type,
            &metadata.identification_number,
        ) {
            (Some(id_type), Some(id_number)) => Some(MercadopagoIdentification {
                id_type: Some(id_type.clone()),
                number: Some(id_number.clone()),
            }),
            _ => None,
        };

        // Build additional_info for anti-fraud from metadata
        let additional_info = {
            let has_payer_info = metadata.payer.is_some();
            let has_item_info = metadata.item.is_some();

            if has_payer_info || has_item_info {
                let additional_payer =
                    metadata
                        .payer
                        .as_ref()
                        .map(|p| MercadopagoAdditionalInfoPayer {
                            first_name: p.first_name.as_ref().map(|s| s.peek().to_string()),
                            last_name: p.last_name.as_ref().map(|s| s.peek().to_string()),
                            phone: p
                                .phone
                                .as_ref()
                                .map(|ph| MercadopagoAdditionalInfoPayerPhone {
                                    number: Some(ph.peek().to_string()),
                                }),
                            address: if p.address.is_some() || p.zip_code.is_some() {
                                Some(MercadopagoAdditionalInfoPayerAddress {
                                    street_name: p.address.as_ref().map(|s| s.peek().to_string()),
                                    zip_code: p.zip_code.as_ref().map(|s| s.peek().to_string()),
                                })
                            } else {
                                None
                            },
                        });

                // Hospitality industry data: the guest goes in `passenger`. A passenger given in
                // the metadata wins; otherwise the payer is the passenger (when named), by name
                // only. The payer's document is not borrowed: it can be the cardholder's while
                // the name is the guest's (a hotel charging a reservation).
                let given_passenger = metadata
                    .item
                    .as_ref()
                    .and_then(|i| i.passenger.clone())
                    .filter(|p| !p.is_empty());
                let payer_passenger = || {
                    metadata
                        .payer
                        .as_ref()
                        .filter(|p| p.first_name.is_some() || p.last_name.is_some())
                        .map(|p| MercadopagoPassenger {
                            first_name: p.first_name.clone(),
                            last_name: p.last_name.clone(),
                            identification: None,
                        })
                };
                let category_descriptor = given_passenger
                    .or_else(payer_passenger)
                    .map(|p| MercadopagoCategoryDescriptor { passenger: Some(p) });

                let event_date = metadata
                    .item
                    .as_ref()
                    .and_then(|i| i.event_date.as_deref())
                    .and_then(normalize_event_date)
                    .or_else(|| common_utils::date_time::date_as_yyyymmddthhmmssmmmz().ok());

                let additional_items = metadata.item.as_ref().map(|i| {
                    vec![MercadopagoAdditionalInfoItem {
                        id: "1".to_string(),
                        title: i.title.clone(),
                        description: i.description.clone(),
                        category_id: i.category_id.clone(),
                        quantity: 1,
                        unit_price: transaction_amount,
                        event_date: event_date.clone(),
                        category_descriptor: category_descriptor.clone(),
                    }]
                });

                Some(MercadopagoAdditionalInfo {
                    payer: additional_payer,
                    items: additional_items,
                })
            } else {
                None
            }
        };

        let (three_d_secure_mode, binary_mode) =
            three_d_secure_fields(router_data.is_three_ds(), capture);

        let application_fee = match metadata.application_fee {
            Some(fee) if fee > 0.0 => {
                let amount_f64 = transaction_amount.get_amount_as_f64();
                let max_fee = amount_f64 * MAX_APPLICATION_FEE_RATIO;
                if fee > max_fee {
                    return Err(errors::ConnectorError::InvalidDataFormat {
                        field_name:
                            "application_fee exceeds maximum allowed (0.7% of transaction_amount)"
                                .into(),
                    }
                    .into());
                }
                Some(fee)
            }
            _ => None,
        };

        // The payment's own description (api2: "Reserva #<id> - <hotel>"), what Mercado Pago
        // shows for the charge, as Checkout Pro and QR already send it. Truncated by characters:
        // a cut by bytes could split a multi-byte character.
        let description = router_data
            .description
            .as_deref()
            .filter(|description| !description.is_empty())
            .map(|description| {
                description
                    .chars()
                    .take(MAX_CARD_DESCRIPTION_CHARS)
                    .collect()
            });

        Ok(Self {
            transaction_amount,
            token,
            description,
            installments,
            payment_method_id,
            issuer_id,
            payer: MercadopagoPayer {
                email: payer_email,
                first_name: payer_first_name,
                last_name: payer_last_name,
                identification: payer_identification,
            },
            capture,
            external_reference: router_data.connector_request_reference_id.clone(),
            binary_mode: Some(binary_mode),
            three_d_secure_mode,
            notification_url,
            statement_descriptor: router_data
                .request
                .billing_descriptor
                .as_ref()
                .and_then(|descriptor| descriptor.statement_descriptor.clone()),
            additional_info,
            application_fee,
        })
    }
}

// ============================================================================
// Checkout Pro - POST /checkout/preferences (hosted checkout redirect)
// ============================================================================

/// Mercado Pago rejects non-public hosts in `back_urls` and `notification_url`.
/// Parses the host (instead of substring-matching the whole URL) so legitimate
/// URLs like `https://shop.com/return?next=localhost` are not dropped.
pub(crate) fn filter_public_url(url: Option<&String>) -> Option<String> {
    let candidate = url?;
    let parsed = url::Url::parse(candidate).ok()?;
    let is_local = match parsed.host()? {
        url::Host::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            domain == "localhost"
                || domain.ends_with(".localhost")
                || domain == "host.docker.internal"
        }
        url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_private(),
        url::Host::Ipv6(ip) => ip.is_loopback() || ip.is_unspecified(),
    };

    if is_local {
        router_env::logger::warn!(
            "mercadopago: dropping non-public URL from the preference payload"
        );
        None
    } else {
        Some(candidate.clone())
    }
}

#[derive(Debug, Serialize)]
pub struct MercadopagoPreferenceItem {
    pub id: String,
    pub title: String,
    pub quantity: i32,
    pub unit_price: FloatMajorUnit,
    pub currency_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoBackUrls {
    pub success: String,
    pub pending: String,
    pub failure: String,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoExcludedPaymentType {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoPreferencePaymentMethods {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installments: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excluded_payment_types: Option<Vec<MercadopagoExcludedPaymentType>>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoPreferencePayer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Secret<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub surname: Option<Secret<String>>,
}

#[derive(Debug, Serialize)]
pub struct MercadopagoPreferenceRequest {
    pub items: Vec<MercadopagoPreferenceItem>,
    pub external_reference: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<MercadopagoPreferencePayer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub back_urls: Option<MercadopagoBackUrls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_return: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statement_descriptor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_methods: Option<MercadopagoPreferencePaymentMethods>,
    /// Marketplace commission for OAuth-connected sellers (preferences use
    /// `marketplace_fee`, unlike direct payments which use `application_fee`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marketplace_fee: Option<f64>,
}

impl TryFrom<&MercadopagoRouterData<&PaymentsAuthorizeRouterData>>
    for MercadopagoPreferenceRequest
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &MercadopagoRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let router_data = item.router_data;

        // Checkout Pro auto-captures inside Mercado Pago: manual capture cannot work.
        if matches!(
            router_data.request.capture_method,
            Some(enums::CaptureMethod::Manual) | Some(enums::CaptureMethod::ManualMultiple)
        ) {
            return Err(errors::ConnectorError::NotImplemented(
                "manual capture for Mercado Pago Checkout Pro".to_string(),
            )
            .into());
        }

        // Merge metadata: request.metadata first, frm_metadata as per-field fallback
        // (api2 sends the marketplace fee through frm_metadata, like the card flow).
        let meta_request =
            MercadopagoMetadata::resolve(router_data.request.metadata.as_ref(), &None, "metadata")?;
        let meta_frm =
            MercadopagoMetadata::resolve(None, &router_data.frm_metadata, "frm_metadata")?;
        let checkout_pro = meta_request
            .checkout_pro
            .or(meta_frm.checkout_pro)
            .unwrap_or_default();
        let application_fee = meta_request.application_fee.or(meta_frm.application_fee);
        let item_info = meta_request.item.or(meta_frm.item);

        let unit_price = item.amount;

        let marketplace_fee = match application_fee {
            Some(fee) if fee > 0.0 => {
                let amount_f64 = unit_price.get_amount_as_f64();
                let max_fee = amount_f64 * MAX_APPLICATION_FEE_RATIO;
                if fee > max_fee {
                    return Err(errors::ConnectorError::InvalidDataFormat {
                        field_name:
                            "application_fee exceeds maximum allowed (0.7% of transaction_amount)"
                                .into(),
                    }
                    .into());
                }
                Some(fee)
            }
            _ => None,
        };

        let title = item_info
            .as_ref()
            .and_then(|i| i.title.clone())
            .or_else(|| router_data.description.clone())
            .unwrap_or_else(|| "Pago".to_string());

        // The buyer returns to Hyperswitch's own redirect-response endpoint
        // (router_return_url), which triggers PSync and only then forwards to the
        // merchant's return_url. Mercado Pago rejects localhost back_urls, so in
        // that case the preference is created without them (webhook/PSync only).
        let back_urls = filter_public_url(
            router_data
                .request
                .router_return_url
                .as_ref()
                .map(PeekInterface::peek),
        )
        .map(|return_url| MercadopagoBackUrls {
            success: return_url.clone(),
            pending: return_url.clone(),
            failure: return_url,
        });
        let auto_return = back_urls.as_ref().map(|_| "approved".to_string());

        let notification_url = filter_public_url(router_data.request.webhook_url.as_ref());

        let payer_email = router_data
            .request
            .email
            .as_ref()
            .map(|e| e.peek().to_string())
            .or_else(|| {
                router_data
                    .get_optional_billing_email()
                    .map(|e| e.peek().to_string())
            });
        let payer_name = router_data
            .get_optional_billing_first_name()
            .map(|n| n.peek().to_string());
        let payer_surname = router_data
            .get_optional_billing_last_name()
            .map(|n| n.peek().to_string());
        let payer = if payer_email.is_some() || payer_name.is_some() || payer_surname.is_some() {
            Some(MercadopagoPreferencePayer {
                email: payer_email.map(Secret::new),
                name: payer_name.map(Secret::new),
                surname: payer_surname.map(Secret::new),
            })
        } else {
            None
        };

        let excluded_payment_types = checkout_pro.excluded_payment_types.as_ref().map(|types| {
            types
                .iter()
                .map(|id| MercadopagoExcludedPaymentType { id: id.clone() })
                .collect::<Vec<_>>()
        });
        let payment_methods =
            if checkout_pro.installments.is_some() || excluded_payment_types.is_some() {
                Some(MercadopagoPreferencePaymentMethods {
                    installments: checkout_pro.installments,
                    excluded_payment_types,
                })
            } else {
                None
            };

        Ok(Self {
            items: vec![MercadopagoPreferenceItem {
                id: router_data.connector_request_reference_id.clone(),
                title,
                quantity: 1,
                unit_price,
                currency_id: router_data.request.currency.to_string(),
                category_id: item_info.and_then(|i| i.category_id),
            }],
            external_reference: router_data.connector_request_reference_id.clone(),
            payer,
            back_urls,
            auto_return,
            notification_url,
            statement_descriptor: router_data
                .request
                .billing_descriptor
                .as_ref()
                .and_then(|descriptor| descriptor.statement_descriptor.clone()),
            binary_mode: checkout_pro.binary_mode,
            payment_methods,
            marketplace_fee,
        })
    }
}

/// Authorize dispatch: Checkout Pro wallet goes to POST /checkout/preferences,
/// everything else keeps the existing card-token POST /v1/payments path.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum MercadopagoAuthorizeRequest {
    Preference(Box<MercadopagoPreferenceRequest>),
    Payment(Box<MercadopagoPaymentsRequest>),
    /// In-person dynamic QR: POST /v1/orders
    Order(Box<super::orders::MercadopagoQrOrderRequest>),
    /// In-person Point card terminal: POST /v1/orders
    PointOrder(Box<super::orders::MercadopagoPointOrderRequest>),
}

impl MercadopagoAuthorizeRequest {
    pub fn is_checkout_pro(payment_method_data: &PaymentMethodData) -> bool {
        matches!(
            payment_method_data,
            PaymentMethodData::Wallet(WalletData::MercadoPagoCheckoutPro {})
        )
    }

    pub fn is_qr(payment_method_data: &PaymentMethodData) -> bool {
        super::orders::is_qr_wallet(payment_method_data)
    }

    pub fn is_point(payment_method_data: &PaymentMethodData) -> bool {
        super::orders::is_point_wallet(payment_method_data)
    }
}

impl TryFrom<&MercadopagoRouterData<&PaymentsAuthorizeRouterData>> for MercadopagoAuthorizeRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &MercadopagoRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        if Self::is_checkout_pro(&item.router_data.request.payment_method_data) {
            Ok(Self::Preference(Box::new(
                MercadopagoPreferenceRequest::try_from(item)?,
            )))
        } else if Self::is_qr(&item.router_data.request.payment_method_data) {
            Ok(Self::Order(Box::new(
                super::orders::MercadopagoQrOrderRequest::try_from(item)?,
            )))
        } else if Self::is_point(&item.router_data.request.payment_method_data) {
            Ok(Self::PointOrder(Box::new(
                super::orders::MercadopagoPointOrderRequest::try_from(item)?,
            )))
        } else {
            Ok(Self::Payment(Box::new(
                MercadopagoPaymentsRequest::try_from(item)?,
            )))
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MercadopagoCaptureRequest {
    pub capture: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_amount: Option<FloatMajorUnit>,
}

impl TryFrom<&MercadopagoRouterData<&PaymentsCaptureRouterData>> for MercadopagoCaptureRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &MercadopagoRouterData<&PaymentsCaptureRouterData>,
    ) -> Result<Self, Self::Error> {
        let router_data = item.router_data;

        let transaction_amount =
            if router_data.request.amount_to_capture != router_data.request.payment_amount {
                Some(item.amount)
            } else {
                None
            };

        Ok(Self {
            capture: true,
            transaction_amount,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct MercadopagoCancelRequest {
    pub status: &'static str,
}

impl Default for MercadopagoCancelRequest {
    fn default() -> Self {
        Self {
            status: "cancelled",
        }
    }
}

// ============================================================================
// Checkout Pro - cancel of an unpaid preference (PUT /checkout/preferences/{id})
// ============================================================================

/// Key of the Checkout Pro preference id in the attempt's `connector_metadata`, stored when
/// Authorize creates the preference.
pub const CHECKOUT_PRO_PREFERENCE_ID_KEY: &str = "preference_id";
/// Error code of a cancel whose preference Mercado Pago answered without expiring it.
const CHECKOUT_PRO_NOT_EXPIRED_CODE: &str = "checkout_pro_preference_not_expired";
const CHECKOUT_PRO_NOT_EXPIRED_MESSAGE: &str =
    "Mercado Pago did not expire the Checkout Pro preference: its page can still be paid";

/// The Checkout Pro preference an attempt was sent to, read from its `connector_metadata`.
/// `None` for any other attempt, and for an empty id.
pub fn checkout_pro_preference_id(connector_metadata: Option<&serde_json::Value>) -> Option<&str> {
    connector_metadata?
        .get(CHECKOUT_PRO_PREFERENCE_ID_KEY)?
        .as_str()
        .filter(|preference_id| !preference_id.is_empty())
}

/// The id a flow sends to Mercado Pago for an attempt: its payment or order id once it has
/// one. A Checkout Pro attempt has none until the buyer pays on the hosted page, so until then
/// the preference it stores stands in for it; that is what lets its cancel reach Mercado Pago.
pub fn connector_transaction_id_or_preference(
    connector_payment_id: Option<&str>,
    connector_metadata: Option<&serde_json::Value>,
) -> Option<String> {
    connector_payment_id
        .or_else(|| checkout_pro_preference_id(connector_metadata))
        .map(str::to_string)
}

/// Whether a cancel targets an unpaid Checkout Pro preference: the id it was given is the
/// preference the attempt stores. That only happens while the attempt has no payment or order
/// id (see [`connector_transaction_id_or_preference`]): a paid Checkout Pro attempt has a
/// numeric payment id, which never equals its preference id (`{collector_id}-{uuid}`), and is
/// voided as a card payment.
pub fn is_checkout_pro_preference_void(
    connector_transaction_id: &str,
    connector_metadata: Option<&serde_json::Value>,
) -> bool {
    checkout_pro_preference_id(connector_metadata) == Some(connector_transaction_id)
}

/// Body of `PUT /checkout/preferences/{id}` that expires an unpaid preference: its validity
/// window is moved into the past, so its checkout page stops taking payments.
#[derive(Debug, Serialize)]
pub struct MercadopagoPreferenceExpireRequest {
    pub expires: bool,
    pub expiration_date_from: String,
    pub expiration_date_to: String,
}

impl MercadopagoPreferenceExpireRequest {
    /// The window ends one minute before `now` (UTC) and starts one minute before that. The
    /// dates are written as the request verified in the sandbox: milliseconds and a `-00:00`
    /// offset (`2026-12-01T19:53:38.000-00:00`).
    pub fn at(
        now: time::PrimitiveDateTime,
    ) -> Result<Self, error_stack::Report<errors::ConnectorError>> {
        let format = time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]-00:00"
        );
        let expiration_date_to = now.saturating_sub(time::Duration::minutes(1));
        let expiration_date_from = expiration_date_to.saturating_sub(time::Duration::minutes(1));
        let write = |date_time: time::PrimitiveDateTime| {
            date_time
                .format(format)
                .map_err(|_| errors::ConnectorError::RequestEncodingFailed)
        };
        Ok(Self {
            expires: true,
            expiration_date_from: write(expiration_date_from)?,
            expiration_date_to: write(expiration_date_to)?,
        })
    }
}

/// What `PUT /checkout/preferences/{id}` answers: the whole preference, of which only what
/// tells whether it still takes payments is read. Every field is optional, so any answer is
/// judged instead of failing the cancel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoPreferenceExpireResponse {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub expires: Option<bool>,
    #[serde(default)]
    pub expiration_date_to: Option<String>,
    #[serde(default)]
    pub external_reference: Option<String>,
}

impl MercadopagoPreferenceExpireResponse {
    /// Whether the preference no longer takes payments at `now`: it expires, and its window
    /// ended. A date that does not parse counts as not expired.
    pub fn is_expired_at(&self, now: time::OffsetDateTime) -> bool {
        self.expires == Some(true)
            && self
                .expiration_date_to
                .as_deref()
                .and_then(parse_offset_date_time)
                .is_some_and(|expiration_date_to| expiration_date_to <= now)
    }
}

/// A date-time with an offset, as Mercado Pago writes it (RFC 3339 or ISO 8601).
fn parse_offset_date_time(value: &str) -> Option<time::OffsetDateTime> {
    use time::format_description::well_known::{Iso8601, Rfc3339};

    let value = value.trim();
    time::OffsetDateTime::parse(value, &Rfc3339)
        .ok()
        .or_else(|| time::OffsetDateTime::parse(value, &Iso8601::PARSING).ok())
}

/// The outcome of the cancel of an unpaid Checkout Pro preference, from Mercado Pago's answer.
///
/// - Expired by `now`: nobody can pay it any more, so the attempt is voided. No payment
///   exists, so the attempt keeps no Mercado Pago id (a later sync still searches by
///   `external_reference`) and its metadata keeps the preference id.
/// - Anything else: the page can still be paid, so the cancel fails and the attempt keeps the
///   status it had (waiting for the buyer). The error carries no status: core keeps an unpaid
///   Checkout Pro attempt waiting, as when Mercado Pago refuses the request outright (see
///   `refused_void_keeps_waiting` in the router).
pub(crate) fn preference_expire_response<F, T>(
    item: ResponseRouterData<F, MercadopagoPreferenceExpireResponse, T, PaymentsResponseData>,
    now: time::OffsetDateTime,
) -> RouterData<F, T, PaymentsResponseData> {
    let preference = item.response;
    if !preference.is_expired_at(now) {
        return RouterData {
            response: Err(ErrorResponse {
                code: CHECKOUT_PRO_NOT_EXPIRED_CODE.to_string(),
                message: CHECKOUT_PRO_NOT_EXPIRED_MESSAGE.to_string(),
                reason: Some(CHECKOUT_PRO_NOT_EXPIRED_MESSAGE.to_string()),
                status_code: item.http_code,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_decline_code: None,
                network_advice_code: None,
                network_error_message: None,
                connector_metadata: None,
            }),
            ..item.data
        };
    }
    let connector_metadata = preference.id.as_ref().map(|preference_id| {
        let mut metadata = serde_json::Map::new();
        metadata.insert(
            CHECKOUT_PRO_PREFERENCE_ID_KEY.to_string(),
            serde_json::Value::String(preference_id.clone()),
        );
        serde_json::Value::Object(metadata)
    });
    RouterData {
        status: enums::AttemptStatus::Voided,
        response: Ok(PaymentsResponseData::TransactionResponse {
            resource_id: ResponseId::NoResponseId,
            redirection_data: Box::new(None),
            mandate_reference: Box::new(None),
            connector_metadata,
            network_txn_id: None,
            connector_response_reference_id: preference.external_reference.or(preference.id),
            incremental_authorization_allowed: None,
            charges: None,
            network_txn_link_id: None,
            payment_account_reference: None,
            authentication_data: None,
        }),
        ..item.data
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MercadopagoPaymentStatus {
    Approved,
    Pending,
    Authorized,
    InProcess,
    InMediation,
    Rejected,
    Cancelled,
    Refunded,
    ChargedBack,
}

impl From<MercadopagoPaymentStatus> for enums::AttemptStatus {
    fn from(status: MercadopagoPaymentStatus) -> Self {
        match status {
            MercadopagoPaymentStatus::Approved => Self::Charged,
            MercadopagoPaymentStatus::Authorized => Self::Authorized,
            MercadopagoPaymentStatus::Pending | MercadopagoPaymentStatus::InProcess => {
                Self::Pending
            }
            MercadopagoPaymentStatus::Rejected => Self::Failure,
            MercadopagoPaymentStatus::Cancelled => Self::Voided,
            // The money was already captured: a refund, chargeback or mediation
            // is its own Hyperswitch record (see the payment-sync reconciliation
            // this payment status drives), and must never regress a settled
            // attempt back to processing/failed.
            MercadopagoPaymentStatus::Refunded
            | MercadopagoPaymentStatus::ChargedBack
            | MercadopagoPaymentStatus::InMediation => Self::Charged,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoPaymentsResponse {
    pub id: i64,
    pub status: MercadopagoPaymentStatus,
    #[serde(default)]
    pub status_detail: Option<String>,
    #[serde(default)]
    pub external_reference: Option<String>,
    #[serde(default)]
    pub date_created: Option<String>,
    #[serde(default)]
    pub date_approved: Option<String>,
    // A newtype over f64 (deserializes transparently from the same JSON number
    // MP sends): needed, rather than a plain f64, so `reported_dispute` below
    // can call `FloatMajorUnitForConnector::convert_back` on it directly —
    // `FloatMajorUnit::new` is private outside `common_utils`.
    #[serde(default)]
    pub transaction_amount: Option<FloatMajorUnit>,
    #[serde(default)]
    pub currency_id: Option<String>,
    #[serde(default)]
    pub payment_method_id: Option<String>,
    #[serde(default)]
    pub payment_type_id: Option<String>,
    /// Authorization code of the card issuer. Absent for non-card payments. A bad shape never
    /// fails the parse.
    #[serde(default, deserialize_with = "deserialize_lenient_code")]
    pub authorization_code: Option<String>,
    /// Refunds Mercado Pago reports directly on the payment object. Kept as
    /// raw JSON: an unexpected shape (not an array, or a malformed entry in
    /// it) must never fail parsing the payment sync response — see
    /// `reported_refunds`, which parses each entry leniently and skips ones it
    /// cannot read.
    #[serde(default)]
    pub refunds: Option<serde_json::Value>,
    /// Present while a 3DS challenge is pending: where and what to POST in the iframe. A bad
    /// shape never fails the parse (it reads as absent).
    #[serde(default, deserialize_with = "deserialize_lenient")]
    pub three_ds_info: Option<MercadopagoThreeDsInfo>,
    /// Undocumented: only read for `data.threeds` (CHALLENGE / AUTHENTICATED /
    /// NOT_AUTHENTICATED), reported by `three_ds_outcome`. A bad shape never fails the parse.
    #[serde(default, deserialize_with = "deserialize_lenient")]
    pub payment_method: Option<MercadopagoPaymentMethodInfo>,
}

/// `three_ds_info` of a payment waiting for its 3DS challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoThreeDsInfo {
    #[serde(default)]
    pub external_resource_url: Option<String>,
    #[serde(default)]
    pub creq: Option<Secret<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoPaymentMethodInfo {
    #[serde(default)]
    pub data: Option<MercadopagoPaymentMethodData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoPaymentMethodData {
    #[serde(default)]
    pub threeds: Option<String>,
}

/// Longest `threeds` value reported as sent. Mercado Pago's values are short upper-case words.
const MAX_THREE_DS_OUTCOME_LEN: usize = 32;

/// The 3DS outcome Mercado Pago reports in `payment_method.data.threeds`, as card
/// authentication data. The router stores it on the attempt and returns it with the payment, so
/// the caller can tell a frictionless authentication from a challenge and from a payment charged
/// without 3DS. Mercado Pago's sync responses are the only other place this outcome exists, and
/// reading them needs the seller's token.
///
/// Only a short word of letters and underscores is reported as sent; anything else is reported
/// as `unrecognized`, so free text from the response is never stored. Every other card field is
/// left empty: the router keeps the values it already holds for them.
fn three_ds_outcome(payment: &MercadopagoPaymentsResponse) -> Option<ConnectorResponseData> {
    let threeds = payment
        .payment_method
        .as_ref()?
        .data
        .as_ref()?
        .threeds
        .as_deref()?
        .trim();
    if threeds.is_empty() {
        return None;
    }
    let reported = if threeds.len() <= MAX_THREE_DS_OUTCOME_LEN
        && threeds.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
    {
        threeds
    } else {
        "unrecognized"
    };
    Some(ConnectorResponseData::with_additional_payment_method_data(
        AdditionalPaymentMethodConnectorResponse::Card {
            authentication_data: Some(serde_json::json!({ "threeds": reported })),
            payment_checks: None,
            card_network: None,
            domestic_network: None,
            auth_code: None,
            processor_card_network: None,
            card_subtype: None,
            card_segment_type: None,
            funding_source: None,
            card_type: None,
            issuer_name: None,
            issuer_country: None,
        },
    ))
}

/// `status_detail` of a payment that is waiting for the buyer to finish the 3DS challenge.
const STATUS_DETAIL_PENDING_CHALLENGE: &str = "pending_challenge";

/// Origins Mercado Pago's challenge page posts its completion message from (exact match).
const MERCADOPAGO_POST_MESSAGE_ORIGINS: [&str; 2] =
    ["https://api.mercadopago.com", "https://www.mercadopago.com"];

/// The `external_resource_url` of a challenge, parsed, when it is one the page can use: https,
/// a domain host (not an IP address), and no userinfo.
///
/// Any domain, not only `mercadopago.com`: in production the challenge is the issuer's ACS, on
/// the bank's or the card network's domain (Mercado Pago's 3DS guide shows
/// `https://acs-public.tp.mastercard.com/...`). Only sandbox challenges are on
/// `api.mercadopago.com`. Restricting the host to Mercado Pago refused every real challenge:
/// two guests on 2026-12-02 could not pay, and the payments expired as
/// `cc_rejected_3ds_challenge`. The completion message is still only accepted from Mercado
/// Pago origins; if it never comes from one, the fallback link takes the buyer on.
fn challenge_url(external_resource_url: &str) -> Option<url::Url> {
    let parsed = url::Url::parse(external_resource_url).ok()?;
    (parsed.scheme() == "https"
        && matches!(parsed.host(), Some(url::Host::Domain(_)))
        && parsed.username().is_empty()
        && parsed.password().is_none())
    .then_some(parsed)
}

/// The challenge URL and request, or which part of `three_ds_info` is unusable. The reason is
/// stored with the failed attempt and outlives the router's logs, so it names the part and
/// never echoes a value Mercado Pago sent.
fn usable_challenge(
    three_ds_info: Option<&MercadopagoThreeDsInfo>,
) -> Result<(url::Url, &Secret<String>), &'static str> {
    // The lenient parse reads a three_ds_info with a field of the wrong type as absent, so
    // this reason covers both.
    let three_ds_info = three_ds_info.ok_or("three_ds_info missing or in an unexpected shape")?;
    let url = three_ds_info
        .external_resource_url
        .as_deref()
        .and_then(challenge_url)
        .ok_or("external_resource_url is not an https URL on a domain without credentials")?;
    let creq = three_ds_info
        .creq
        .as_ref()
        .filter(|creq| !creq.peek().trim().is_empty())
        .ok_or("no creq")?;
    Ok((url, creq))
}

/// Delay between the `COMPLETE` message and the status query: MP's payment status lags the
/// end of the challenge by ~2-3 s (1 s later it is still `pending_challenge`).
const CHALLENGE_COMPLETE_WAIT_MS: u32 = 3000;

/// Delay before showing the manual "continue" link, in case no message ever arrives.
const CHALLENGE_FALLBACK_LINK_MS: u32 = 60_000;

/// One entry of `MercadopagoPaymentsResponse::refunds`. Deliberately tolerant:
/// every field is optional (except via `id`, which is required for the entry
/// to be usable) so a single unexpected shape does not fail the whole array.
#[derive(Debug, Clone, Deserialize)]
struct MercadopagoPaymentRefundEntry {
    #[serde(default, deserialize_with = "deserialize_code")]
    id: Option<String>,
    #[serde(default)]
    amount: Option<FloatMajorUnit>,
    #[serde(default)]
    status: Option<String>,
}

impl MercadopagoPaymentRefundEntry {
    fn into_reported_refund(self, currency: enums::Currency) -> Option<ConnectorReportedRefund> {
        let connector_refund_id = self.id?;
        // A missing amount must never silently become a 0-amount refund:
        // skip the entry instead (it will simply be retried on the next
        // sync once Mercado Pago's response is well-formed).
        let amount = match self.amount {
            Some(amount) => amount,
            None => {
                router_env::logger::warn!(
                    connector_refund_id = %connector_refund_id,
                    "mercadopago: skipping a reported refund with no amount"
                );
                return None;
            }
        };
        let amount = match utils::convert_back_amount_to_minor_units(
            &FloatMajorUnitForConnector,
            amount,
            currency,
        ) {
            Ok(amount) => amount,
            Err(error) => {
                router_env::logger::warn!(
                    ?error,
                    connector_refund_id = %connector_refund_id,
                    "mercadopago: could not convert a reported refund's amount, skipping it"
                );
                return None;
            }
        };
        Some(ConnectorReportedRefund {
            amount_is_remaining_balance: false,
            amount_is_cumulative_total: false,
            connector_refund_id,
            amount,
            status: mercadopago_reported_refund_status(self.status.as_deref()),
        })
    }
}

/// Mercado Pago's own refund status vocabulary, mapped tolerantly: any status
/// this doesn't recognize (or that is missing) is treated as still pending
/// rather than failing the sync.
fn mercadopago_reported_refund_status(status: Option<&str>) -> enums::RefundStatus {
    match status {
        Some("approved") => enums::RefundStatus::Success,
        Some("rejected" | "cancelled") => enums::RefundStatus::Failure,
        // "pending", "in_process", anything unrecognized, or missing.
        _ => enums::RefundStatus::Pending,
    }
}

/// Maps a `charged_back` payment's `status_detail` to a dispute status, per
/// the Mercado Pago contract: `in_process` is still open, `settled` means the
/// chargeback stuck (Hyperswitch lost the dispute), `reimbursed` means the
/// chargeback was reverted back to the merchant (Hyperswitch won it). Any
/// other value (or a missing one) is conservatively left open.
fn mercadopago_reported_dispute_status(status_detail: Option<&str>) -> enums::DisputeStatus {
    match status_detail {
        Some("settled") => enums::DisputeStatus::DisputeLost,
        Some("reimbursed") => enums::DisputeStatus::DisputeWon,
        _ => enums::DisputeStatus::DisputeOpened,
    }
}

impl MercadopagoPaymentsResponse {
    /// Receipt data of this payment as connector metadata, `None` without an authorization code.
    fn receipt_metadata(&self) -> Option<serde_json::Value> {
        utils::merge_receipt_into_metadata(
            None,
            Some(utils::ReceiptMetadata {
                authorization_code: self.authorization_code.clone(),
                ticket_number: None,
                reference_number: None,
            }),
        )
    }

    fn is_pending_challenge(&self) -> bool {
        self.status == MercadopagoPaymentStatus::Pending
            && self.status_detail.as_deref() == Some(STATUS_DETAIL_PENDING_CHALLENGE)
    }

    /// Attempt status of this payment: a `pending_challenge` is `AuthenticationPending` (the
    /// buyer still owes the 3DS challenge), every other status keeps its plain mapping.
    fn attempt_status(&self) -> enums::AttemptStatus {
        if self.is_pending_challenge() {
            enums::AttemptStatus::AuthenticationPending
        } else {
            enums::AttemptStatus::from(self.status.clone())
        }
    }

    /// Parses `refunds[]` leniently: an entry that fails to parse, or that
    /// has no usable id, is skipped and logged rather than failing the sync.
    fn reported_refunds(&self) -> Vec<MercadopagoPaymentRefundEntry> {
        let mut parsed = Vec::new();
        let raw_entries: &[serde_json::Value] = match &self.refunds {
            None | Some(serde_json::Value::Null) => &[],
            Some(serde_json::Value::Array(entries)) => entries,
            Some(_) => {
                router_env::logger::warn!(
                    "mercadopago: payment `refunds` is not an array, ignoring it"
                );
                &[]
            }
        };
        for raw_entry in raw_entries {
            match serde_json::from_value::<MercadopagoPaymentRefundEntry>(raw_entry.clone()) {
                Ok(entry) if entry.id.is_some() => parsed.push(entry),
                Ok(_) => router_env::logger::warn!(
                    "mercadopago: skipping a reported refund with no usable id"
                ),
                Err(error) => router_env::logger::warn!(
                    ?error,
                    "mercadopago: skipping a malformed reported refund entry"
                ),
            }
        }
        parsed
    }

    /// A `charged_back` payment has no disputed-amount field of its own: the
    /// whole payment's `transaction_amount` is used, per the Mercado Pago
    /// contract (a full chargeback is the only kind MP's payment object
    /// reports).
    fn reported_dispute(&self, currency: enums::Currency) -> Option<ConnectorReportedDispute> {
        if self.status != MercadopagoPaymentStatus::ChargedBack {
            return None;
        }
        let transaction_amount = self.transaction_amount?;
        let amount = utils::convert_back_amount_to_minor_units(
            &FloatMajorUnitForConnector,
            transaction_amount,
            currency,
        )
        .map_err(|error| {
            router_env::logger::warn!(
                ?error,
                "mercadopago: could not convert the charged-back amount, skipping the dispute"
            );
        })
        .ok()?;

        Some(ConnectorReportedDispute {
            connector_dispute_id: self.id.to_string(),
            stage: enums::DisputeStage::Dispute,
            status: mercadopago_reported_dispute_status(self.status_detail.as_deref()),
            connector_status: "charged_back".to_string(),
            amount,
            currency,
            reason: self.status_detail.clone(),
        })
    }

    /// Builds the reported-activity carrier from this payment's `refunds[]` and (when
    /// `charged_back`) its own chargeback status. `None` when there is
    /// nothing to report, so the caller never attaches an empty carrier.
    pub(crate) fn reported_activity(
        &self,
        currency: enums::Currency,
    ) -> Option<ConnectorReportedActivity> {
        let refunds: Vec<ConnectorReportedRefund> = self
            .reported_refunds()
            .into_iter()
            .filter_map(|entry| entry.into_reported_refund(currency))
            .collect();
        let dispute = self.reported_dispute(currency);

        if refunds.is_empty() && dispute.is_none() {
            None
        } else {
            Some(ConnectorReportedActivity { refunds, dispute })
        }
    }
}

/// Maps a payment to router data without ever emitting a redirect: used by every flow except
/// Authorize (PSync, CompleteAuthorize, webhooks), where a still-pending challenge just stays
/// `AuthenticationPending` until a later sync finalizes it.
impl<F, T> TryFrom<ResponseRouterData<F, MercadopagoPaymentsResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<F, MercadopagoPaymentsResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        payment_to_router_data(item, None)
    }
}

fn payment_to_router_data<F, T>(
    item: ResponseRouterData<F, MercadopagoPaymentsResponse, T, PaymentsResponseData>,
    redirection_data: Option<RedirectForm>,
) -> Result<RouterData<F, T, PaymentsResponseData>, error_stack::Report<errors::ConnectorError>> {
    let connector_transaction_id = item.response.id.to_string();
    let status = item.response.attempt_status();
    let connector_response =
        three_ds_outcome(&item.response).or(item.data.connector_response.clone());

    let response = if status == enums::AttemptStatus::Failure {
        let error_code = item
            .response
            .status_detail
            .clone()
            .unwrap_or_else(|| "rejected".to_string());
        let error_message = get_mercadopago_error_message(&error_code);

        Err(ErrorResponse {
            code: error_code.clone(),
            message: error_message.clone(),
            reason: Some(error_message.clone()),
            status_code: item.http_code,
            attempt_status: Some(status),
            connector_transaction_id: Some(connector_transaction_id.clone()),
            connector_metadata: None,
            network_advice_code: None,
            network_decline_code: Some(error_code),
            network_error_message: Some(error_message),
            connector_response_reference_id: None,
        })
    } else {
        Ok(PaymentsResponseData::TransactionResponse {
            resource_id: ResponseId::ConnectorTransactionId(connector_transaction_id.clone()),
            redirection_data: Box::new(redirection_data),
            mandate_reference: Box::new(None),
            connector_metadata: item.response.receipt_metadata(),
            network_txn_id: None,
            connector_response_reference_id: item
                .response
                .external_reference
                .or(Some(connector_transaction_id)),
            incremental_authorization_allowed: None,
            charges: None,
            network_txn_link_id: None,
            payment_account_reference: None,
            authentication_data: None,
        })
    };

    Ok(RouterData {
        status,
        response,
        connector_response,
        ..item.data
    })
}

// ============================================================================
// Checkout Pro - Responses (preference on Authorize, search on PSync)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoPreferenceResponse {
    /// Preference id, format "{collector_id}-{uuid}" — a String, which is what
    /// disambiguates the untagged enum against payments (id: i64).
    pub id: String,
    /// Hosted checkout URL. Required on purpose: a payment response never has it,
    /// so an untagged match can't confuse the two variants.
    pub init_point: String,
    #[serde(default)]
    pub sandbox_init_point: Option<String>,
    #[serde(default)]
    pub external_reference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MercadopagoAuthorizeResponse {
    /// `id: i64` + `status` — fails to parse a preference (id is a String there).
    /// Boxed: `MercadopagoPaymentsResponse` is large enough to trip
    /// clippy::large_enum_variant against the much smaller `Preference` variant.
    Payment(Box<MercadopagoPaymentsResponse>),
    /// `id: String` + `init_point` — fails to parse a payment (no init_point)
    Preference(Box<MercadopagoPreferenceResponse>),
}

impl
    TryFrom<
        ResponseRouterData<
            Authorize,
            MercadopagoAuthorizeResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    > for RouterData<Authorize, PaymentsAuthorizeData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<
            Authorize,
            MercadopagoAuthorizeResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        match item.response {
            MercadopagoAuthorizeResponse::Payment(payment) => {
                // Only Authorize can start a challenge: it is the one flow that hands the
                // buyer's browser a page. A challenge it cannot hand over (no usable
                // `three_ds_info`) fails here rather than waiting 24 h for Mercado Pago to
                // expire it.
                if payment.is_pending_challenge() {
                    return build_challenge_authorize_response(
                        &payment,
                        payment.three_ds_info.as_ref(),
                        item.data,
                        item.http_code,
                    );
                }
                payment_to_router_data(
                    ResponseRouterData {
                        response: *payment,
                        data: item.data,
                        http_code: item.http_code,
                    },
                    None,
                )
            }
            MercadopagoAuthorizeResponse::Preference(preference) => {
                // The MP payment does not exist until the buyer pays on the hosted
                // page: no transaction id yet. PSync finds it by external_reference
                // and its resource_id promotion persists the real id on the attempt.
                let redirection_data = RedirectForm::Form {
                    endpoint: Secret::new(preference.init_point.clone()),
                    method: Method::Get,
                    form_fields: HashMap::new(),
                };

                Ok(Self {
                    status: enums::AttemptStatus::AuthenticationPending,
                    response: Ok(PaymentsResponseData::TransactionResponse {
                        resource_id: ResponseId::NoResponseId,
                        redirection_data: Box::new(Some(redirection_data)),
                        mandate_reference: Box::new(None),
                        connector_metadata: Some(
                            serde_json::json!({ "preference_id": preference.id }),
                        ),
                        network_txn_id: None,
                        connector_response_reference_id: preference
                            .external_reference
                            .clone()
                            .or(Some(preference.id.clone())),
                        incremental_authorization_allowed: None,
                        charges: None,
                        network_txn_link_id: None,
                        payment_account_reference: None,
                        authentication_data: None,
                    }),
                    ..item.data
                })
            }
        }
    }
}

/// Authorize outcome for a payment that is waiting for its 3DS challenge: the buyer is sent to
/// a Hyperswitch-served page that hosts Mercado Pago's challenge in an iframe. A top-level form
/// POST to MP would authenticate the card but strand the buyer on a blank MP page, so a plain
/// `RedirectForm::Form` cannot be used here.
fn build_challenge_authorize_response(
    payment: &MercadopagoPaymentsResponse,
    three_ds_info: Option<&MercadopagoThreeDsInfo>,
    data: RouterData<Authorize, PaymentsAuthorizeData, PaymentsResponseData>,
    http_code: u16,
) -> Result<
    RouterData<Authorize, PaymentsAuthorizeData, PaymentsResponseData>,
    error_stack::Report<errors::ConnectorError>,
> {
    let connector_transaction_id = payment.id.to_string();

    // Only ever POST the challenge request over https, and never an empty challenge request.
    let (external_resource_url, creq) = match usable_challenge(three_ds_info) {
        Ok(challenge) => challenge,
        Err(unusable) => {
            let message = format!("Mercado Pago returned an unusable 3DS challenge: {unusable}");
            return Ok(RouterData {
                status: enums::AttemptStatus::Failure,
                response: Err(ErrorResponse {
                    code: "invalid_3ds_challenge".to_string(),
                    message: message.clone(),
                    reason: Some(message),
                    status_code: http_code,
                    attempt_status: Some(enums::AttemptStatus::Failure),
                    connector_transaction_id: Some(connector_transaction_id),
                    connector_metadata: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_response_reference_id: None,
                }),
                ..data
            });
        }
    };

    let complete_authorize_url = data.request.get_complete_authorize_url()?;
    // The URL as parsed and checked, so the browser posts to exactly the host that was
    // allowed.
    let html_data = build_challenge_page(
        external_resource_url.as_str(),
        creq.peek(),
        complete_authorize_url.peek(),
    );

    Ok(RouterData {
        status: enums::AttemptStatus::AuthenticationPending,
        response: Ok(PaymentsResponseData::TransactionResponse {
            resource_id: ResponseId::ConnectorTransactionId(connector_transaction_id.clone()),
            redirection_data: Box::new(Some(RedirectForm::Html {
                html_data: Secret::new(html_data),
            })),
            mandate_reference: Box::new(None),
            connector_metadata: None,
            network_txn_id: None,
            connector_response_reference_id: payment
                .external_reference
                .clone()
                .or(Some(connector_transaction_id)),
            incremental_authorization_allowed: None,
            charges: None,
            network_txn_link_id: None,
            payment_account_reference: None,
            authentication_data: None,
        }),
        connector_response: three_ds_outcome(payment).or(data.connector_response.clone()),
        ..data
    })
}

/// Escapes a value for HTML text or a quoted attribute.
fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Encodes a value as a double-quoted JavaScript string literal that is safe inside an inline
/// `<script>` (nothing in it can close the tag or break out of the literal).
fn escape_js_string(value: &str) -> String {
    let quoted = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    quoted
        .replace('<', "\\u003C")
        .replace('>', "\\u003E")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Self-contained page that runs Mercado Pago's 3DS challenge inside an iframe: a hidden form
/// POSTs `creq` to the challenge URL with the iframe as its target. MP reports the end of the
/// challenge with `window.parent.postMessage({status: "COMPLETE"})` from its own origin; only
/// that origin is trusted, and only to decide WHEN this page moves on to the
/// complete-authorize URL, where the payment outcome is read back server-side from MP. A
/// "continue" link appears after a minute in case no message ever arrives: the complete
/// authorize call is a read-only status query, so going early is harmless.
fn build_challenge_page(
    external_resource_url: &str,
    creq: &str,
    complete_authorize_url: &str,
) -> String {
    let action = escape_html(external_resource_url);
    let creq_html = escape_html(creq);
    let continue_href = escape_html(complete_authorize_url);
    let complete_url_js = escape_js_string(complete_authorize_url);
    let origins_js = escape_js_string(&MERCADOPAGO_POST_MESSAGE_ORIGINS.join(","));
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Verifying your card</title>
<style>
  body {{ font-family: Arial, Helvetica, sans-serif; text-align: center; padding: 24px; }}
  #mercadopagoChallengeFrame {{ width: 500px; height: 600px; border: 0; max-width: 100%; }}
  @media (max-width: 600px) {{
    body {{ padding: 12px; }}
    #mercadopagoChallengeFrame {{ width: 100%; height: 440px; }}
  }}
</style>
</head>
<body>
<p id="mercadopagoWaiting">Verifying your card, please wait&hellip;</p>
<iframe id="mercadopagoChallengeFrame" name="mercadopagoChallengeFrame" title="3-D Secure challenge"></iframe>
<form id="mercadopagoChallengeForm" method="post" action="{action}" target="mercadopagoChallengeFrame" style="display:none;">
<input type="hidden" name="creq" value="{creq_html}">
</form>
<p id="mercadopagoContinue" style="display:none;"><a href="{continue_href}" id="mercadopagoContinueLink">Continue</a></p>
<script type="text/javascript">
(function () {{
  var completeUrl = {complete_url_js};
  var allowedOrigins = {origins_js}.split(",");
  var navigated = false;

  // The page has no buyer locale from the router, so it follows the browser: Spanish and
  // Portuguese get their own copy, anything else keeps the English markup.
  var copies = {{
    es: ["Verificando tu tarjeta", "Estamos verificando tu tarjeta, espera un momento\u2026", "Continuar", "Verificaci\u00f3n 3-D Secure"],
    pt: ["Verificando seu cart\u00e3o", "Estamos verificando seu cart\u00e3o, aguarde um momento\u2026", "Continuar", "Verifica\u00e7\u00e3o 3-D Secure"]
  }};
  var browserLanguage = String((navigator.languages && navigator.languages[0]) || navigator.language || "").toLowerCase().slice(0, 2);
  var copy = copies[browserLanguage];
  if (copy) {{
    document.documentElement.lang = browserLanguage;
    document.title = copy[0];
    document.getElementById("mercadopagoWaiting").textContent = copy[1];
    document.getElementById("mercadopagoContinueLink").textContent = copy[2];
    document.getElementById("mercadopagoChallengeFrame").title = copy[3];
  }}

  function goToComplete() {{
    if (navigated) {{ return; }}
    navigated = true;
    window.location.href = completeUrl;
  }}

  window.addEventListener("message", function (event) {{
    if (allowedOrigins.indexOf(event.origin) === -1) {{ return; }}
    var data = event.data;
    if (typeof data === "string") {{
      try {{ data = JSON.parse(data); }} catch (e) {{ return; }}
    }}
    if (!data || data.status !== "COMPLETE") {{ return; }}
    window.setTimeout(goToComplete, {CHALLENGE_COMPLETE_WAIT_MS});
  }});

  window.setTimeout(function () {{
    document.getElementById("mercadopagoContinue").style.display = "block";
  }}, {CHALLENGE_FALLBACK_LINK_MS});

  document.getElementById("mercadopagoChallengeForm").submit();
}})();
</script>
</body></html>"#
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoSearchResponse {
    /// DELIBERATELY required (no serde default): with a default, a single-payment
    /// response would deserialize as `Search { results: [] }` and every PSync
    /// would silently report "buyer hasn't paid yet".
    pub results: Vec<MercadopagoPaymentsResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MercadopagoPSyncResponse {
    /// Must stay FIRST: `results` is required, so a payment body falls through,
    /// while `{"results": [], ...}` (buyer hasn't paid) matches here.
    Search(MercadopagoSearchResponse),
    Payment(Box<MercadopagoPaymentsResponse>),
}

impl MercadopagoPSyncResponse {
    /// The payment object this sync resolved to, if any — the most recent
    /// search result for a Checkout Pro promotion, or the payment body
    /// itself. Used to build the reported-activity carrier; a rejected or
    /// cancelled search result naturally reports nothing (a payment that was
    /// never captured has no refunds or chargeback), so no special-casing is
    /// needed to match `keep_waiting_for_payment` below.
    pub(crate) fn resolved_payment(&self) -> Option<&MercadopagoPaymentsResponse> {
        match self {
            Self::Payment(payment) => Some(payment.as_ref()),
            Self::Search(search) => search.results.first(),
        }
    }
}

impl<F, T> TryFrom<ResponseRouterData<F, MercadopagoPSyncResponse, T, PaymentsResponseData>>
    for RouterData<F, T, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<F, MercadopagoPSyncResponse, T, PaymentsResponseData>,
    ) -> Result<Self, Self::Error> {
        match item.response {
            MercadopagoPSyncResponse::Payment(payment) => Self::try_from(ResponseRouterData {
                response: *payment,
                data: item.data,
                http_code: item.http_code,
            }),
            MercadopagoPSyncResponse::Search(search) => {
                // Promotion path (Checkout Pro attempt without a transaction id):
                // the search runs over OUR external_reference — never over ids taken
                // from the redirect query string, which the buyer controls. Results
                // come sorted by date_created desc, so first = most recent.
                match search.results.into_iter().next() {
                    // Never promote (nor hard-fail on) a rejected/cancelled payment
                    // while the hosted session can still be retried: the buyer may
                    // pay again on the same preference, and a terminal Failure here
                    // would lose that second payment and block future syncs
                    // (check_force_psync_precondition excludes Failure).
                    Some(payment)
                        if matches!(
                            payment.status,
                            MercadopagoPaymentStatus::Rejected
                                | MercadopagoPaymentStatus::Cancelled
                        ) =>
                    {
                        Ok(keep_waiting_for_payment(item.data, None))
                    }
                    Some(payment) => Self::try_from(ResponseRouterData {
                        response: payment,
                        data: item.data,
                        http_code: item.http_code,
                    }),
                    // Empty search = the buyer hasn't paid yet.
                    None => Ok(keep_waiting_for_payment(item.data, None)),
                }
            }
        }
    }
}

/// How long, in seconds, the search has to keep missing a card charge before it is considered
/// never created. Mercado Pago documents no delay for a payment to be listed; measured on
/// 2026-12-30, an approved and a rejected one were listed in under 5 seconds. Sandbox accounts
/// (`TEST-` tokens) listed none, so there an unanswered charge ends as failed even if it was
/// created.
const CARD_SEARCH_WAIT_SECONDS: i64 = 60 * 60;

/// Key of the attempt's metadata with the time (Unix seconds) of the first sync that missed its
/// payment. The wait counts from it and not from the attempt's creation, which can be long
/// before the charge when a payment is created first and confirmed later.
const MISSING_SINCE_KEY: &str = "mp_missing_since";

/// Attempt age up to which a missing payment proves anything: the search covers the last 3
/// months by default, so an older charge may exist and not be listed.
const CARD_SEARCH_MAX_AGE: time::Duration = time::Duration::days(60);

/// Sync outcome for a card attempt without a transaction id, searched by our
/// `external_reference`. Unlike Checkout Pro, a card attempt is a single charge nobody can pay
/// again: a payment found is final whatever its status, and one that never shows up was never
/// created.
pub(super) fn sync_card_search(
    item: ResponseRouterData<
        PSync,
        MercadopagoSearchResponse,
        PaymentsSyncData,
        PaymentsResponseData,
    >,
) -> Result<PaymentsSyncRouterData, error_stack::Report<errors::ConnectorError>> {
    if let Some(payment) = item.response.results.into_iter().next() {
        return RouterData::try_from(ResponseRouterData {
            response: payment,
            data: item.data,
            http_code: item.http_code,
        });
    }

    let now = common_utils::date_time::now_unix_timestamp();
    let missing_since = item
        .data
        .request
        .connector_meta
        .as_ref()
        .and_then(|metadata| metadata.get(MISSING_SINCE_KEY)?.as_i64());
    let Some(missing_since) = missing_since else {
        let first_miss = serde_json::json!({ MISSING_SINCE_KEY: now });
        return Ok(keep_waiting_for_payment(item.data, Some(first_miss)));
    };
    // Without the attempt's age there is no telling, so it keeps waiting.
    let is_covered = item
        .data
        .request
        .attempt_created_at
        .is_some_and(|created_at| {
            common_utils::date_time::now() - created_at <= CARD_SEARCH_MAX_AGE
        });
    if !is_covered || now - missing_since < CARD_SEARCH_WAIT_SECONDS {
        return Ok(keep_waiting_for_payment(item.data, None));
    }

    let message = "Mercado Pago did not create the payment".to_string();
    Ok(RouterData {
        status: enums::AttemptStatus::Failure,
        response: Err(ErrorResponse {
            code: "processing_error".to_string(),
            message: message.clone(),
            reason: Some(message),
            status_code: item.http_code,
            attempt_status: Some(enums::AttemptStatus::Failure),
            connector_transaction_id: None,
            connector_metadata: None,
            network_advice_code: None,
            network_decline_code: None,
            network_error_message: None,
            connector_response_reference_id: None,
        }),
        ..item.data
    })
}

/// Sync outcome for an attempt whose payment is not (yet) usable: a Checkout Pro
/// one the buyer has not paid, or a card one Mercado Pago does not list yet.
/// Preserves the current attempt status — asserting a fixed status here could
/// resurrect an attempt that already failed for other reasons.
fn keep_waiting_for_payment<F, T>(
    data: RouterData<F, T, PaymentsResponseData>,
    connector_metadata: Option<serde_json::Value>,
) -> RouterData<F, T, PaymentsResponseData> {
    RouterData {
        response: Ok(PaymentsResponseData::TransactionResponse {
            resource_id: ResponseId::NoResponseId,
            redirection_data: Box::new(None),
            mandate_reference: Box::new(None),
            connector_metadata,
            network_txn_id: None,
            connector_response_reference_id: None,
            incremental_authorization_allowed: None,
            charges: None,
            network_txn_link_id: None,
            payment_account_reference: None,
            authentication_data: None,
        }),
        ..data
    }
}

pub(super) fn get_mercadopago_error_message(status_detail: &str) -> String {
    match status_detail {
        // Card rejections - bad filled data
        "cc_rejected_bad_filled_card_number" => "The card number is incorrect".to_string(),
        "cc_rejected_bad_filled_date" => "The expiration date is incorrect".to_string(),
        "cc_rejected_bad_filled_other" => "Some card detail is incorrect".to_string(),
        "cc_rejected_bad_filled_security_code" => {
            "The security code (CVV) is incorrect".to_string()
        }

        // Card rejections - card issues
        "cc_rejected_blacklist" => "The card is blocked".to_string(),
        "cc_rejected_call_for_authorize" => {
            "The payment requires authorization - call your bank".to_string()
        }
        "cc_rejected_card_disabled" => "The card is disabled - contact your bank".to_string(),
        "cc_rejected_card_error" => "The card could not be processed".to_string(),
        "cc_rejected_card_type_not_allowed" => {
            "This card type is not allowed for this payment".to_string()
        }

        // Card rejections - transaction issues
        "cc_rejected_duplicated_payment" => "This payment has already been processed".to_string(),
        "cc_rejected_high_risk" => "The payment was rejected due to high risk".to_string(),
        "cc_rejected_insufficient_amount" => "Insufficient funds".to_string(),
        "cc_rejected_invalid_installments" => {
            "Invalid number of installments for this card".to_string()
        }
        "cc_rejected_max_attempts" => {
            "Maximum retry attempts reached - try with another card".to_string()
        }
        "cc_rejected_other_reason" => "The payment was rejected by the card issuer".to_string(),

        // 3DS rejections
        "cc_rejected_3ds_challenge" => "Payment rejected for not passing 3DS challenge".to_string(),
        "cc_rejected_3ds_mandatory" => {
            "3DS authentication is mandatory for this payment".to_string()
        }

        // Amount/limit rejections
        "cc_amount_rate_limit_exceeded" => "Amount exceeds the allowed rate limit".to_string(),
        "rejected_by_regulations" => "Payment rejected due to regulatory restrictions".to_string(),

        // Bank/debit card rejections
        "bank_error" => "Bank processing error - try again later".to_string(),
        "insufficient_amount" => "Insufficient funds in the account".to_string(),
        "rejected_by_bank" => "The payment was rejected by the bank".to_string(),

        // Pending states
        "pending_contingency" => "Payment is pending due to a processing contingency".to_string(),
        "pending_review_manual" => "Payment is under manual review".to_string(),
        "pending_waiting_payment" => "Waiting for payment confirmation".to_string(),
        "pending_waiting_transfer" => "Waiting for bank transfer".to_string(),
        "pending_challenge" => "Payment requires additional authentication".to_string(),
        "pending_provider_response" => "Waiting for payment provider response".to_string(),

        // Approved states
        "accredited" => "Payment approved and credited".to_string(),
        "partially_refunded" => "Payment partially refunded".to_string(),

        // Refund/chargeback states
        "refunded" => "Payment has been refunded".to_string(),
        "charged_back" => "Payment has been charged back".to_string(),
        "in_mediation" => "Payment is in dispute mediation".to_string(),
        "bpp_refunded" => "Payment refunded by buyer protection".to_string(),
        "reimbursed" => "Payment has been reimbursed".to_string(),

        // Cancellation states
        "by_admin" => "Payment cancelled by administrator".to_string(),
        "by_collector" => "Payment cancelled by merchant".to_string(),
        "by_payer" => "Payment cancelled by payer".to_string(),
        "expired" => "Payment expired".to_string(),

        // Default
        _ => format!("Payment rejected: {}", status_detail),
    }
}

/// Get a descriptive error message for API validation errors (HTTP 400)
fn get_api_validation_error_message(error_code: &str, cause_code: Option<&str>) -> String {
    match error_code {
        "bad_request" => match cause_code {
            Some("1") | Some("3") => "Invalid or missing parameters in the request".to_string(),
            Some("2") => {
                "Invalid token - the card token may have expired or is invalid".to_string()
            }
            Some("4") => "Invalid customer data".to_string(),
            Some("5") => "Invalid card data".to_string(),
            Some("6") => "Invalid security code".to_string(),
            Some("7") => "Invalid expiration date".to_string(),
            Some("8") => "Invalid card number".to_string(),
            Some("105") => "User not found or invalid user".to_string(),
            Some("106") => "Card token not found or expired".to_string(),
            Some("107") => "Card not found".to_string(),
            Some("109") => "Invalid card expiration date".to_string(),
            Some("145") => "User ID is required".to_string(),
            Some("150") => "Payer email must be different from collector email".to_string(),
            Some("151") => "Payer ID must be different from collector ID".to_string(),
            Some("160") => "Card issuer not found".to_string(),
            Some("200") => "Invalid amount".to_string(),
            Some("205") | Some("E205") => "Card number is required".to_string(),
            Some("208") | Some("E208") => "Card expiration month is required".to_string(),
            Some("209") | Some("E209") => "Card expiration year is required".to_string(),
            Some("212") | Some("E212") => "Card type is required".to_string(),
            Some("213") | Some("E213") => "Document type is required".to_string(),
            Some("214") | Some("E214") => "Document number is required".to_string(),
            Some("220") | Some("E220") => "Card issuer is required".to_string(),
            Some("221") | Some("E221") => "Invalid card number".to_string(),
            Some("224") | Some("E224") => "Security code is required".to_string(),
            Some("E301") => "Invalid card number".to_string(),
            Some("E302") => "Invalid security code".to_string(),
            Some("316") => "Cardholder name is required".to_string(),
            Some("322") => "Invalid document type".to_string(),
            Some("323") => "Invalid document number".to_string(),
            Some("324") => "Invalid document subtype".to_string(),
            Some("325") => "Invalid document number for the document type".to_string(),
            Some("326") => "Invalid document type for the country".to_string(),
            _ => "Invalid request parameters".to_string(),
        },
        "invalid_token" => "The card token is invalid or has expired".to_string(),
        "invalid_card_expiration_month" => "Invalid card expiration month".to_string(),
        "invalid_card_expiration_year" => "Invalid card expiration year".to_string(),
        "invalid_security_code" => "Invalid card security code".to_string(),
        "invalid_card_number" => "Invalid card number".to_string(),
        "invalid_payer_email" => "Invalid payer email".to_string(),
        "invalid_installments" => "Invalid number of installments".to_string(),
        "invalid_issuer_id" => "Invalid card issuer".to_string(),
        "invalid_payment_method_id" => "Invalid payment method".to_string(),
        "invalid_transaction_amount" => "Invalid transaction amount".to_string(),
        "json_syntax_error" => "Invalid JSON format in the request".to_string(),
        "required_properties" => "Required fields are missing in the request".to_string(),
        "unsupported_properties" => "Unsupported fields in the request".to_string(),
        "property_type" => "Invalid field type in the request".to_string(),
        "property_value" => "Invalid field value in the request".to_string(),
        "internal_error" => "Internal server error - please try again".to_string(),
        _ => format!("API error: {}", error_code),
    }
}

#[derive(Debug, Serialize)]
pub struct MercadopagoRefundRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<FloatMajorUnit>,
}

impl<F> TryFrom<&MercadopagoRouterData<&RefundsRouterData<F>>> for MercadopagoRefundRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &MercadopagoRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        Ok(Self {
            amount: Some(item.amount),
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MercadopagoRefundStatus {
    Approved,
    #[default]
    Pending,
    Rejected,
    Cancelled,
}

impl From<MercadopagoRefundStatus> for enums::RefundStatus {
    fn from(status: MercadopagoRefundStatus) -> Self {
        match status {
            MercadopagoRefundStatus::Approved => Self::Success,
            MercadopagoRefundStatus::Pending => Self::Pending,
            MercadopagoRefundStatus::Rejected | MercadopagoRefundStatus::Cancelled => Self::Failure,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefundResponse {
    pub id: i64,
    #[serde(default)]
    pub status: MercadopagoRefundStatus,
    #[serde(default)]
    pub amount: Option<f64>,
    #[serde(default)]
    pub date_created: Option<String>,
}

impl TryFrom<RefundsResponseRouterData<Execute, RefundResponse>> for RefundsRouterData<Execute> {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: RefundsResponseRouterData<Execute, RefundResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id.to_string(),
                refund_status: enums::RefundStatus::from(item.response.status),
            }),
            ..item.data
        })
    }
}

impl TryFrom<RefundsResponseRouterData<RSync, RefundResponse>> for RefundsRouterData<RSync> {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: RefundsResponseRouterData<RSync, RefundResponse>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            response: Ok(RefundsResponseData {
                connector_refund_id: item.response.id.to_string(),
                refund_status: enums::RefundStatus::from(item.response.status),
            }),
            ..item.data
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoErrorResponse {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub status: Option<i32>,
    #[serde(default)]
    pub cause: Option<Vec<MercadopagoErrorCause>>,
    /// Orders API shape: `{"errors":[{"code","message","details":[...]}]}`. Kept untyped so an
    /// unexpected value can never fail the parse of an error response.
    #[serde(default)]
    pub errors: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoErrorCause {
    #[serde(default, deserialize_with = "deserialize_code")]
    pub code: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// Like `deserialize_code`, but a value that is neither text nor a number is `None` instead of
/// an error, so an optional informative field can never fail the whole response.
fn deserialize_lenient_code<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<serde_json::Value> = DeDeserialize::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(text)) => Some(text),
        Some(serde_json::Value::Number(number)) => Some(number.to_string()),
        _ => None,
    })
}

fn deserialize_code<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    let value: Option<serde_json::Value> = DeDeserialize::deserialize(deserializer)?;
    match value {
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(serde_json::Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(D::Error::custom("expected string or number")),
        None => Ok(None),
    }
}

impl MercadopagoErrorResponse {
    fn order_error(&self) -> Option<&serde_json::Value> {
        self.errors.as_ref()?.as_array()?.first()
    }

    /// Whether this is an error of the Orders API (`{"errors":[...]}`), as opposed to one of
    /// the Payments API (`{"message","error","status","cause"}`).
    pub(super) fn is_orders_api_error(&self) -> bool {
        self.order_error().is_some()
    }

    fn order_error_text(&self, key: &str) -> Option<String> {
        self.order_error()?
            .get(key)?
            .as_str()
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    }

    pub fn get_error_code(&self) -> String {
        self.error
            .clone()
            .or_else(|| {
                self.cause
                    .as_ref()
                    .and_then(|c| c.first())
                    .and_then(|c| c.code.clone())
            })
            .or_else(|| self.order_error_text("code"))
            .unwrap_or_else(|| "UNKNOWN_ERROR".to_string())
    }

    pub fn get_error_message(&self) -> String {
        if let Some(message) = self.order_error_text("message") {
            return message;
        }

        let error_code = self.error.as_deref().unwrap_or("");
        let cause_code = self
            .cause
            .as_ref()
            .and_then(|c| c.first())
            .and_then(|c| c.code.as_deref());

        // Use descriptive message based on error code and cause
        let descriptive_message = get_api_validation_error_message(error_code, cause_code);

        // If we have a specific message from the API and it's not just "Params Error",
        // append it for context
        if !self.message.is_empty() && self.message != "Params Error" {
            format!("{} - {}", descriptive_message, self.message)
        } else {
            descriptive_message
        }
    }

    pub fn get_detailed_reason(&self) -> Option<String> {
        let order_details = self
            .order_error()
            .and_then(|error| error.get("details"))
            .and_then(serde_json::Value::as_array)
            .map(|details| {
                details
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|joined| !joined.is_empty());
        if order_details.is_some() {
            return order_details;
        }

        self.cause
            .as_ref()
            .map(|causes| {
                causes
                    .iter()
                    .filter_map(|c| match (&c.code, &c.description) {
                        (Some(code), Some(desc)) => Some(format!("Code {}: {}", code, desc)),
                        (Some(code), None) => Some(format!("Code {}", code)),
                        (None, Some(desc)) => Some(desc.clone()),
                        (None, None) => None,
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .filter(|s| !s.is_empty())
    }
}

// ============================================================================
// Webhook Types
// ============================================================================

/// Webhooks v1 / app-level push format: full JSON body.
/// Payment example: {"action":"payment.created","data":{"id":"150211668619"},...}
/// Chargeback example (app-level push only, never via `notification_url`):
/// {"type":"topic_chargebacks_wh","actions":["created"],
///  "data":{"id":"<chargeback id>","payment_id":168355689156},...}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoWebhookBody {
    #[serde(default)]
    pub id: Option<serde_json::Value>,
    pub live_mode: Option<bool>,
    #[serde(rename = "type")]
    pub webhook_type: Option<String>,
    pub date_created: Option<String>,
    #[serde(default)]
    pub application_id: Option<serde_json::Value>,
    #[serde(default)]
    pub user_id: Option<serde_json::Value>,
    pub api_version: Option<String>,
    /// Present on payment/refund notifications ("payment.updated", ...).
    /// Absent on the dedicated chargeback push format, which uses `actions`
    /// (plural, below) and `type` instead.
    #[serde(default)]
    pub action: Option<String>,
    /// Only present on the chargeback push format. Not otherwise consumed;
    /// kept for observability (visible via `get_webhook_resource_object`'s
    /// masked_serialize logging is action-based, not actions-based, so this
    /// mainly documents the wire format for future readers).
    #[serde(default)]
    pub actions: Option<Vec<String>>,
    pub data: MercadopagoWebhookData,
}

/// Feed v2 format: minimal JSON with resource and topic
/// Example: {"resource":"150211668619","topic":"payment"}
/// Used by "MercadoPago Feed v2.0 payment" user-agent
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoWebhookFeedBody {
    pub resource: String,
    pub topic: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MercadopagoWebhookBodyEnum {
    // Boxed: `MercadopagoWebhookBody` is large enough to trip
    // clippy::large_enum_variant against the much smaller `Feed` variant.
    Full(Box<MercadopagoWebhookBody>),
    Feed(MercadopagoWebhookFeedBody),
}

impl MercadopagoWebhookBodyEnum {
    /// Classifies the notification into what Hyperswitch can act on: which
    /// payment (if any) needs a re-sync, or that there is nothing to do.
    /// Both `get_webhook_event_type` and `get_webhook_object_reference_id`
    /// (in `mercadopago.rs`) go through this single place so the two stay
    /// consistent with each other.
    pub fn classify(&self) -> MercadopagoWebhookNotification {
        match self {
            Self::Full(body) => body.classify(),
            Self::Feed(body) => match body.topic.as_str() {
                "payment" => MercadopagoWebhookNotification::Payment {
                    payment_id: body.resource.clone(),
                },
                // Feed v2 never carries the payment a chargeback applies to.
                "chargebacks" => MercadopagoWebhookNotification::ChargebackWithoutPayment,
                _ => MercadopagoWebhookNotification::Unknown,
            },
        }
    }

    /// Convert to a unified struct for get_webhook_resource_object (implements ErasedMaskSerialize)
    pub fn to_resource_object(&self) -> MercadopagoWebhookResourceObject {
        match self {
            Self::Full(body) => MercadopagoWebhookResourceObject {
                resource_id: body.data.id.clone(),
                topic: body
                    .webhook_type
                    .clone()
                    .unwrap_or_else(|| "payment".to_string()),
                action: body.action.clone(),
            },
            Self::Feed(body) => MercadopagoWebhookResourceObject {
                resource_id: body.resource.clone(),
                topic: body.topic.clone(),
                action: None,
            },
        }
    }
}

impl MercadopagoWebhookBody {
    fn classify(&self) -> MercadopagoWebhookNotification {
        // The dedicated chargeback push: no singular `action`, `type` names
        // the topic. The chargeback id (`data.id`) is never usable as a
        // payment id — only `data.payment_id`, when present, is.
        if self.webhook_type.as_deref() == Some("topic_chargebacks_wh") {
            return chargeback_notification(self.data.payment_id.as_deref());
        }

        // Orders API (QR, Point): every `order.*` action only signals that the order changed;
        // the state is read back with a live sync of the order, never taken from this body.
        if self.webhook_type.as_deref() == Some("order") {
            return MercadopagoWebhookNotification::Order {
                order_id: self.data.id.clone(),
            };
        }

        match self.action.as_deref() {
            Some("payment.created") | Some("payment.updated") => {
                MercadopagoWebhookNotification::Payment {
                    payment_id: self.data.id.clone(),
                }
            }
            // Refund state is read from the payment's own PSync response
            // (`refunds[]`), never from the webhook body itself:
            // Mercado Pago's webhook payloads carry no refund status or
            // amount, only a resource id.
            Some("refund.created") | Some("refund.updated") => {
                MercadopagoWebhookNotification::Refund
            }
            // Not observed from Mercado Pago via `notification_url` in
            // practice (chargebacks arrive through the `topic_chargebacks_wh`
            // push above, or the IPN `chargebacks` topic/query below), kept
            // for forward compatibility with the documented action names.
            Some("chargeback.created") | Some("chargeback.updated") => {
                chargeback_notification(self.data.payment_id.as_deref())
            }
            _ => MercadopagoWebhookNotification::Unknown,
        }
    }
}

fn chargeback_notification(payment_id: Option<&str>) -> MercadopagoWebhookNotification {
    match payment_id {
        Some(payment_id) => MercadopagoWebhookNotification::ChargebackWithPayment {
            payment_id: payment_id.to_string(),
        },
        None => MercadopagoWebhookNotification::ChargebackWithoutPayment,
    }
}

/// Unified resource object for logging (implements ErasedMaskSerialize)
#[derive(Debug, Clone, Serialize)]
pub struct MercadopagoWebhookResourceObject {
    #[serde(rename = "resource_id")]
    pub resource_id: String,
    pub topic: String,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MercadopagoWebhookData {
    pub id: String,
    /// The payment a chargeback applies to. Mercado Pago sends this as either
    /// a JSON number or a string depending on the push format, hence the
    /// tolerant deserializer (shared with `MercadopagoErrorCause::code`).
    #[serde(default, deserialize_with = "deserialize_code")]
    pub payment_id: Option<String>,
}

/// A Mercado Pago webhook notification, normalized across all wire formats
/// (Webhooks v1 / app-level push, Feed v2, IPN legacy) into what Hyperswitch
/// can act on. Never carries a status: Mercado Pago webhooks only ever
/// signal "something changed on this id", so every supported variant here
/// just triggers a live PSync — MP's own API, called with the
/// merchant's credentials, is the only source of truth for the actual state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MercadopagoWebhookNotification {
    /// A payment notification: PSync `payment_id`.
    Payment {
        payment_id: String,
    },
    /// A chargeback notification that names the payment it applies to: PSync
    /// that payment id (the sync itself reconciles the dispute record).
    ChargebackWithPayment {
        payment_id: String,
    },
    /// A chargeback notification without a payment id (e.g. the IPN
    /// `topic=chargebacks` fallback, which carries only the chargeback id):
    /// nothing safe to sync against a chargeback id alone — never treat a
    /// chargeback id as a payment id.
    ChargebackWithoutPayment,
    /// An Orders API notification (`type: order`): PSync the order id.
    Order {
        order_id: String,
    },
    /// A refund notification: refund state is read from the payment's own
    /// PSync response, never from here.
    Refund,
    Unknown,
}

impl MercadopagoWebhookNotification {
    /// The payment id to PSync, if this notification calls for one.
    pub fn payment_id_to_sync(&self) -> Option<&str> {
        match self {
            Self::Payment { payment_id } | Self::ChargebackWithPayment { payment_id } => {
                Some(payment_id.as_str())
            }
            Self::Order { order_id } => Some(order_id.as_str()),
            Self::ChargebackWithoutPayment | Self::Refund | Self::Unknown => None,
        }
    }
}

impl From<&MercadopagoWebhookNotification> for api_models::webhooks::IncomingWebhookEvent {
    fn from(notification: &MercadopagoWebhookNotification) -> Self {
        match notification {
            MercadopagoWebhookNotification::Payment { .. }
            | MercadopagoWebhookNotification::Order { .. }
            | MercadopagoWebhookNotification::ChargebackWithPayment { .. } => {
                Self::PaymentIntentProcessing
            }
            MercadopagoWebhookNotification::ChargebackWithoutPayment
            | MercadopagoWebhookNotification::Refund
            | MercadopagoWebhookNotification::Unknown => Self::EventNotSupported,
        }
    }
}

/// Builders shared by the transformer tests, the connector (header) tests and other
/// connectors' transformer tests that need a card charge `RouterData`.
#[cfg(test)]
pub(crate) mod test_support {
    use std::marker::PhantomData;

    use common_utils::types::MinorUnit;
    use hyperswitch_domain_models::{
        address::{Address, AddressDetails},
        payment_address::PaymentAddress,
        payment_method_data::Card,
        router_request_types::{
            CompleteAuthorizeData, PaymentMethodTokenizationData, PaymentsAuthorizeData,
        },
        types::PaymentsCompleteAuthorizeRouterData,
    };

    use super::*;

    pub(crate) const MINOR_AMOUNT: i64 = 15000;

    pub(crate) fn card(holder_name: Option<&str>) -> PaymentMethodData {
        PaymentMethodData::Card(Card {
            card_number: "4509953566233704".parse().unwrap(),
            card_exp_month: Secret::new("11".to_string()),
            card_exp_year: Secret::new("2030".to_string()),
            card_cvc: Secret::new("123".to_string()),
            card_holder_name: holder_name.map(|name| Secret::new(name.to_string())),
            ..Default::default()
        })
    }

    /// The billing a connector reads (`payment_method_data.billing`), with only a name.
    pub(crate) fn billing(first_name: &str, last_name: &str) -> PaymentAddress {
        let billing = Address {
            address: Some(AddressDetails {
                first_name: Some(Secret::new(first_name.to_string())),
                last_name: Some(Secret::new(last_name.to_string())),
                ..Default::default()
            }),
            ..Default::default()
        };
        PaymentAddress::new(None, None, Some(billing), None)
    }

    /// A minimal but complete `RouterData`: only the fields the connector reads are set.
    pub(crate) fn router_data<Flow, Req, Res>(
        request: Req,
        frm_metadata: Option<serde_json::Value>,
        address: PaymentAddress,
    ) -> RouterData<Flow, Req, Res> {
        RouterData {
            flow: PhantomData,
            merchant_id: common_utils::id_type::MerchantId::default(),
            customer_id: None,
            connector_customer: None,
            connector: "mercadopago".to_string(),
            payment_id: "pay_mp_1".to_string(),
            attempt_id: "pay_mp_1_1".to_string(),
            tenant_id: common_utils::id_type::TenantId::try_from_string("public".to_string())
                .unwrap(),
            status: enums::AttemptStatus::Pending,
            payment_method: enums::PaymentMethod::Card,
            connector_auth_type: ConnectorAuthType::HeaderKey {
                api_key: Secret::new("TEST-access-token".to_string()),
            },
            description: None,
            address,
            auth_type: enums::AuthenticationType::NoThreeDs,
            connector_meta_data: None,
            connector_wallets_details: None,
            amount_captured: None,
            access_token: None,
            session_token: None,
            reference_id: None,
            payment_method_token: Some(
                hyperswitch_domain_models::router_data::PaymentMethodToken::Token(Secret::new(
                    "card-token-1".to_string(),
                )),
            ),
            recurring_mandate_payment_data: None,
            preprocessing_id: None,
            payment_method_balance: None,
            connector_api_version: None,
            request,
            response: Err(ErrorResponse::default()),
            connector_request_reference_id: "pxs_mp_1".to_string(),
            #[cfg(feature = "payouts")]
            payout_method_data: None,
            #[cfg(feature = "payouts")]
            quote_id: None,
            test_mode: Some(true),
            connector_http_status_code: None,
            external_latency: None,
            apple_pay_flow: None,
            frm_metadata: frm_metadata.map(Secret::new),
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

    /// A card charge (`POST /v1/payments`) with the given payment metadata.
    pub(crate) fn authorize_router_data(
        metadata: Option<serde_json::Value>,
        frm_metadata: Option<serde_json::Value>,
    ) -> PaymentsAuthorizeRouterData {
        let request = PaymentsAuthorizeData {
            payment_method_data: card(Some("ANA GOMEZ")),
            amount: MINOR_AMOUNT,
            order_tax_amount: None,
            email: None,
            customer_name: None,
            currency: enums::Currency::ARS,
            confirm: true,
            capture_method: Some(enums::CaptureMethod::Automatic),
            router_return_url: None,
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
            metadata,
            authentication_data: None,
            request_extended_authorization: None,
            split_payments: None,
            minor_amount: MinorUnit::new(MINOR_AMOUNT),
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
        };
        router_data(request, frm_metadata, PaymentAddress::default())
    }

    /// The buyer's return from the 3DS challenge page (`GET /v1/payments/{id}`).
    pub(crate) fn complete_authorize_router_data(
        connector_transaction_id: &str,
    ) -> PaymentsCompleteAuthorizeRouterData {
        let request = CompleteAuthorizeData {
            payment_method_data: None,
            amount: MINOR_AMOUNT,
            email: None,
            currency: enums::Currency::ARS,
            confirm: true,
            statement_descriptor_suffix: None,
            capture_method: Some(enums::CaptureMethod::Automatic),
            setup_future_usage: None,
            mandate_id: None,
            off_session: None,
            setup_mandate_details: None,
            redirect_response: None,
            browser_info: None,
            connector_transaction_id: Some(connector_transaction_id.to_string()),
            connector_meta: None,
            complete_authorize_url: None,
            metadata: None,
            customer_acceptance: None,
            request_incremental_authorization: false,
            authentication_data: None,
            payment_method_type: None,
            minor_amount: MinorUnit::new(MINOR_AMOUNT),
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
            customer_id: None,
            billing_descriptor: None,
            payment_channel: None,
            enable_partial_authorization: None,
            order_details: None,
            enable_overcapture: None,
            feature_metadata: None,
            enable_account_name_verification: None,
        };
        let mut router_data = router_data(request, None, PaymentAddress::default());
        router_data.auth_type = enums::AuthenticationType::ThreeDs;
        router_data
    }

    /// Server-side card tokenization (`POST /v1/card_tokens`), which sees only
    /// `frm_metadata` (the tokenization request carries no payment metadata).
    pub(crate) fn tokenization_router_data(
        holder_name: Option<&str>,
        address: PaymentAddress,
        frm_metadata: Option<serde_json::Value>,
    ) -> TokenizationRouterData {
        let request = PaymentMethodTokenizationData {
            payment_method_data: card(holder_name),
            payment_method_type: None,
            browser_info: None,
            currency: enums::Currency::ARS,
            amount: Some(MINOR_AMOUNT),
            split_payments: None,
            customer_acceptance: None,
            setup_future_usage: None,
            setup_mandate_details: None,
            mandate_id: None,
            router_return_url: None,
            capture_method: None,
        };
        router_data(request, frm_metadata, address)
    }
}

#[cfg(test)]
mod tests {
    use common_utils::types::{AmountConvertor, MinorUnit};
    use hyperswitch_domain_models::{
        payment_address::PaymentAddress, router_flow_types::payments::PSync,
        router_request_types::PaymentsSyncData, types::PaymentsCompleteAuthorizeRouterData,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn orders_api_error_keeps_its_code_message_and_details() {
        // Real answer of POST /v1/orders for an unknown POS.
        let error: MercadopagoErrorResponse = serde_json::from_str(
            r#"{"errors":[{"code":"pos_not_found","message":"External POS id not found",
                "details":["$.config.qr.external_pos_id NOEXISTE00 was not found"]}]}"#,
        )
        .expect("the Orders error shape parses");
        assert_eq!(error.get_error_code(), "pos_not_found");
        assert_eq!(error.get_error_message(), "External POS id not found");
        assert_eq!(
            error.get_detailed_reason().as_deref(),
            Some("$.config.qr.external_pos_id NOEXISTE00 was not found")
        );
    }

    #[test]
    fn an_unexpected_errors_value_does_not_fail_the_error_parse() {
        let error: MercadopagoErrorResponse =
            serde_json::from_str(r#"{"message":"bad","error":"bad_request","errors":"nope"}"#)
                .expect("an unknown errors value is tolerated");
        assert_eq!(error.get_error_code(), "bad_request");
        assert!(error.get_detailed_reason().is_none());
    }

    const PAYMENT_JSON: &str = r#"{
        "id": 123456789,
        "status": "approved",
        "status_detail": "accredited",
        "external_reference": "pay_abc_1",
        "transaction_amount": 100.5
    }"#;

    const PREFERENCE_JSON: &str = r#"{
        "id": "1963547549-6b18effb-eeba-4daa-9c57-6c916c8f1775",
        "init_point": "https://www.mercadopago.com.ar/checkout/v1/redirect?pref_id=x",
        "sandbox_init_point": "https://sandbox.mercadopago.com.ar/checkout/v1/redirect?pref_id=x",
        "external_reference": "pay_abc_1"
    }"#;

    #[test]
    fn metadata_scoped_value_wins_over_flat() {
        let request = serde_json::json!({
            "payment_method_id": "master",
            "installments": 3,
            "mercadopago": { "payment_method_id": "visa", "issuer_id": "310" }
        });
        let meta = MercadopagoMetadata::resolve(Some(&request), &None, "metadata").unwrap();
        assert_eq!(meta.payment_method_id.as_deref(), Some("visa"));
        assert_eq!(meta.issuer_id.as_deref(), Some("310"));
        // Keys missing from the scoped object still come from the flat ones.
        assert_eq!(meta.installments, Some(3));
    }

    #[test]
    fn metadata_flat_keys_still_work() {
        let request = serde_json::json!({ "payment_method_id": "visa", "installments": 6 });
        let meta = MercadopagoMetadata::resolve(Some(&request), &None, "metadata").unwrap();
        assert_eq!(meta.payment_method_id.as_deref(), Some("visa"));
        assert_eq!(meta.installments, Some(6));
    }

    #[test]
    fn metadata_missing_values_stay_none() {
        let request = serde_json::json!({ "other_connector": { "payment_method_id": 7 } });
        let meta = MercadopagoMetadata::resolve(Some(&request), &None, "metadata").unwrap();
        assert!(meta.payment_method_id.is_none());
        let meta = MercadopagoMetadata::resolve(None, &None, "metadata").unwrap();
        assert!(meta.payment_method_id.is_none());
    }

    #[test]
    fn metadata_falls_back_to_frm_metadata() {
        let frm = Some(Secret::new(serde_json::json!({
            "payment_method_id": "amex",
            "identification_type": "DNI"
        })));
        let request = serde_json::json!({ "installments": 2 });
        let meta = MercadopagoMetadata::resolve(Some(&request), &frm, "metadata").unwrap();
        assert_eq!(meta.payment_method_id.as_deref(), Some("amex"));
        assert_eq!(meta.identification_type.as_deref(), Some("DNI"));
        assert_eq!(meta.installments, Some(2));

        let scoped_frm = Some(Secret::new(
            serde_json::json!({ "mercadopago": { "identification_type": "CUIT" } }),
        ));
        let meta = MercadopagoMetadata::resolve(None, &scoped_frm, "frm_metadata").unwrap();
        assert_eq!(meta.identification_type.as_deref(), Some("CUIT"));
    }

    #[test]
    fn metadata_request_wins_over_frm_metadata() {
        let frm = Some(Secret::new(
            serde_json::json!({ "payment_method_id": "amex" }),
        ));
        let request = serde_json::json!({ "mercadopago": { "payment_method_id": "visa" } });
        let meta = MercadopagoMetadata::resolve(Some(&request), &frm, "metadata").unwrap();
        assert_eq!(meta.payment_method_id.as_deref(), Some("visa"));
    }

    #[test]
    fn authorize_response_discriminates_payment_from_preference() {
        let payment: MercadopagoAuthorizeResponse = serde_json::from_str(PAYMENT_JSON).unwrap();
        assert!(matches!(payment, MercadopagoAuthorizeResponse::Payment(p) if p.id == 123456789));

        let preference: MercadopagoAuthorizeResponse =
            serde_json::from_str(PREFERENCE_JSON).unwrap();
        match preference {
            MercadopagoAuthorizeResponse::Preference(p) => {
                assert!(p.init_point.contains("checkout/v1/redirect"));
                assert_eq!(p.external_reference.as_deref(), Some("pay_abc_1"));
            }
            MercadopagoAuthorizeResponse::Payment(_) => {
                panic!("preference response must not parse as payment")
            }
        }
    }

    #[test]
    fn psync_response_single_payment_is_not_swallowed_by_search_variant() {
        // Guard for the serde trap: `results` must stay required, otherwise this
        // payment body would deserialize as Search { results: [] }.
        let parsed: MercadopagoPSyncResponse = serde_json::from_str(PAYMENT_JSON).unwrap();
        assert!(matches!(parsed, MercadopagoPSyncResponse::Payment(p) if p.id == 123456789));
    }

    #[test]
    fn psync_response_search_variants() {
        let empty: MercadopagoPSyncResponse =
            serde_json::from_str(r#"{"results": [], "paging": {"total": 0}}"#).unwrap();
        assert!(matches!(empty, MercadopagoPSyncResponse::Search(s) if s.results.is_empty()));

        let with_result: MercadopagoPSyncResponse = serde_json::from_str(&format!(
            r#"{{"results": [{PAYMENT_JSON}], "paging": {{"total": 1}}}}"#
        ))
        .unwrap();
        assert!(matches!(with_result, MercadopagoPSyncResponse::Search(s) if s.results.len() == 1));
    }

    #[test]
    fn filter_public_url_drops_local_hosts() {
        for local in [
            "http://localhost:8080/return",
            "http://sub.localhost/return",
            "http://127.0.0.1/return",
            "http://127.5.5.5/return",
            "http://[::1]/return",
            "http://0.0.0.0/return",
            "http://10.0.0.5/return",
            "http://192.168.1.10/return",
            "http://host.docker.internal:8080/return",
            "not a url",
        ] {
            assert_eq!(filter_public_url(Some(&local.to_string())), None, "{local}");
        }

        // Host parsing, not substring matching: these are legitimate public URLs.
        for public in [
            "https://pxsol.com/return",
            "https://shop.com/return?next=localhost",
            "https://mylocalhost.shop/return",
            "https://declensional-moira-bruno.ngrok-free.dev/payments/x/y/redirect/response/mercadopago",
        ] {
            assert_eq!(
                filter_public_url(Some(&public.to_string())),
                Some(public.to_string()),
                "{public}"
            );
        }

        assert_eq!(filter_public_url(None), None);
    }

    // ------------------------------------------------------------------
    // T1: webhook body parsing / classification
    // ------------------------------------------------------------------

    #[test]
    fn classifies_webhooks_v1_payment_notification() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"action":"payment.updated","data":{"id":"150211668619"},"type":"payment"}"#,
        )
        .unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::Payment {
                payment_id: "150211668619".to_string()
            }
        );
    }

    #[test]
    fn classifies_chargeback_push_with_payment_id_as_numeric_json() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"type":"topic_chargebacks_wh","actions":["created"],
                "data":{"id":"cb_1","payment_id":168355689156}}"#,
        )
        .unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::ChargebackWithPayment {
                payment_id: "168355689156".to_string()
            }
        );
    }

    #[test]
    fn classifies_chargeback_push_with_payment_id_as_string() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"type":"topic_chargebacks_wh","actions":["created"],
                "data":{"id":"cb_1","payment_id":"168355689156"}}"#,
        )
        .unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::ChargebackWithPayment {
                payment_id: "168355689156".to_string()
            }
        );
    }

    #[test]
    fn classifies_chargeback_push_without_payment_id_as_unsupported() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"type":"topic_chargebacks_wh","actions":["created"],"data":{"id":"cb_1"}}"#,
        )
        .unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::ChargebackWithoutPayment
        );
        assert_eq!(
            api_models::webhooks::IncomingWebhookEvent::from(&body.classify()),
            api_models::webhooks::IncomingWebhookEvent::EventNotSupported
        );
        // Never a payment id to sync against.
        assert_eq!(body.classify().payment_id_to_sync(), None);
    }

    #[test]
    fn classifies_refund_action_as_not_supported() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"action":"refund.created","data":{"id":"r_1"},"type":"payment"}"#,
        )
        .unwrap();
        assert_eq!(body.classify(), MercadopagoWebhookNotification::Refund);
        assert_eq!(
            api_models::webhooks::IncomingWebhookEvent::from(&body.classify()),
            api_models::webhooks::IncomingWebhookEvent::EventNotSupported
        );
    }

    #[test]
    fn classifies_unknown_action_as_not_supported() {
        let body: MercadopagoWebhookBodyEnum = serde_json::from_str(
            r#"{"action":"something.else","data":{"id":"x"},"type":"payment"}"#,
        )
        .unwrap();
        assert_eq!(body.classify(), MercadopagoWebhookNotification::Unknown);
    }

    #[test]
    fn classifies_feed_v2_payment_topic() {
        let body: MercadopagoWebhookBodyEnum =
            serde_json::from_str(r#"{"resource":"150211668619","topic":"payment"}"#).unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::Payment {
                payment_id: "150211668619".to_string()
            }
        );
    }

    #[test]
    fn classifies_feed_v2_chargebacks_topic_as_unsupported() {
        let body: MercadopagoWebhookBodyEnum =
            serde_json::from_str(r#"{"resource":"cb_1","topic":"chargebacks"}"#).unwrap();
        assert_eq!(
            body.classify(),
            MercadopagoWebhookNotification::ChargebackWithoutPayment
        );
    }

    #[test]
    fn payment_notification_never_carries_a_chargeback_id_as_payment_id() {
        // Regression guard for the original bug: a chargeback notification's
        // own id must never surface as the payment id to sync.
        let chargeback = MercadopagoWebhookNotification::ChargebackWithoutPayment;
        assert_eq!(chargeback.payment_id_to_sync(), None);
    }

    // ------------------------------------------------------------------
    // T2: PSync status mapping + refunds[] / dispute carrier
    // ------------------------------------------------------------------

    #[test]
    fn refunded_charged_back_and_in_mediation_map_to_charged() {
        for status in [
            MercadopagoPaymentStatus::Refunded,
            MercadopagoPaymentStatus::ChargedBack,
            MercadopagoPaymentStatus::InMediation,
        ] {
            assert_eq!(
                enums::AttemptStatus::from(status),
                enums::AttemptStatus::Charged
            );
        }
    }

    #[test]
    fn payment_authorization_code_becomes_receipt_metadata() {
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(r#"{"id":1,"status":"approved","authorization_code":"301299"}"#)
                .unwrap();
        assert_eq!(
            payment.receipt_metadata(),
            Some(serde_json::json!({"authorization_code": "301299"}))
        );
        let numeric: MercadopagoPaymentsResponse =
            serde_json::from_str(r#"{"id":1,"status":"approved","authorization_code":301299}"#)
                .unwrap();
        assert_eq!(numeric.authorization_code.as_deref(), Some("301299"));
    }

    #[test]
    fn missing_or_bad_authorization_code_never_fails_the_payment() {
        for body in [
            r#"{"id":1,"status":"approved"}"#,
            r#"{"id":1,"status":"approved","authorization_code":null}"#,
            r#"{"id":1,"status":"approved","authorization_code":" "}"#,
            r#"{"id":1,"status":"approved","authorization_code":{"x":1}}"#,
            r#"{"id":1,"status":"approved","authorization_code":true}"#,
        ] {
            let payment: MercadopagoPaymentsResponse = serde_json::from_str(body).unwrap();
            assert_eq!(payment.receipt_metadata(), None, "{body}");
        }
    }

    fn payment_response_with_refunds(
        refunds_json: &str,
        status: &str,
    ) -> MercadopagoPaymentsResponse {
        serde_json::from_str(&format!(
            r#"{{"id":168355689156,"status":"{status}","transaction_amount":1000.0,
                "currency_id":"ARS","refunds":{refunds_json}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn parses_refunds_and_converts_float_to_minor_units() {
        let payment = payment_response_with_refunds(
            r#"[{"id":1,"amount":10.5,"status":"approved"}]"#,
            "approved",
        );
        let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
        assert_eq!(activity.refunds.len(), 1);
        assert_eq!(activity.refunds[0].connector_refund_id, "1");
        assert_eq!(activity.refunds[0].amount, MinorUnit::new(1050));
        assert_eq!(activity.refunds[0].status, enums::RefundStatus::Success);
    }

    #[test]
    fn parses_refund_id_as_numeric_or_string() {
        let payment = payment_response_with_refunds(
            r#"[{"id":1,"amount":10.0,"status":"pending"},
                {"id":"2","amount":5.0,"status":"pending"}]"#,
            "approved",
        );
        let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
        let ids: Vec<_> = activity
            .refunds
            .iter()
            .map(|r| r.connector_refund_id.as_str())
            .collect();
        assert_eq!(ids, vec!["1", "2"]);
    }

    #[test]
    fn unknown_refund_status_is_tolerantly_mapped_to_pending() {
        let payment = payment_response_with_refunds(
            r#"[{"id":1,"amount":10.0,"status":"some_new_status_mp_might_add"}]"#,
            "approved",
        );
        let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
        assert_eq!(activity.refunds[0].status, enums::RefundStatus::Pending);
    }

    #[test]
    fn in_process_and_rejected_and_cancelled_refund_statuses_map_correctly() {
        let payment = payment_response_with_refunds(
            r#"[{"id":1,"amount":1.0,"status":"in_process"},
                {"id":2,"amount":1.0,"status":"rejected"},
                {"id":3,"amount":1.0,"status":"cancelled"}]"#,
            "approved",
        );
        let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
        assert_eq!(activity.refunds[0].status, enums::RefundStatus::Pending);
        assert_eq!(activity.refunds[1].status, enums::RefundStatus::Failure);
        assert_eq!(activity.refunds[2].status, enums::RefundStatus::Failure);
    }

    #[test]
    fn payment_without_a_refunds_field_parses_fine() {
        // The common case: most payments carry no `refunds` at all.
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(r#"{"id":1,"status":"approved","transaction_amount":100.0}"#)
                .unwrap();
        assert!(payment.refunds.is_none());
        assert!(payment.reported_activity(enums::Currency::ARS).is_none());
    }

    #[test]
    fn a_malformed_individual_refund_entry_is_skipped_not_fatal() {
        let payment = payment_response_with_refunds(
            r#"[{"id":1,"amount":10.0,"status":"approved"},
                {"amount":5.0,"status":"approved"},
                "not-an-object"]"#,
            "approved",
        );
        let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
        // Only the first, well-formed entry survives.
        assert_eq!(activity.refunds.len(), 1);
        assert_eq!(activity.refunds[0].connector_refund_id, "1");
    }

    #[test]
    fn a_refund_entry_without_an_amount_is_skipped_not_defaulted_to_zero() {
        let payment =
            payment_response_with_refunds(r#"[{"id":1,"status":"approved"}]"#, "approved");
        assert!(payment.reported_activity(enums::Currency::ARS).is_none());
    }

    /// Shape of a real `GET /v1/payments/{id}` response (production, 2026-09-24)
    /// for a payment refunded by Mercado Pago's buyer protection, not through
    /// Hyperswitch. Ids and references are anonymized; field names, value types
    /// (integer amounts and ids) and the extra refund fields are kept as seen.
    const REAL_REFUNDED_PAYMENT_JSON: &str = r#"{
        "id": 111111111111,
        "status": "refunded",
        "status_detail": "bpp_refunded",
        "transaction_amount": 138000,
        "transaction_amount_refunded": 138000,
        "currency_id": "ARS",
        "external_reference": "2000000000000000",
        "refunds": [{
            "id": 2222222222,
            "payment_id": 111111111111,
            "amount": 138000,
            "status": "approved",
            "refund_mode": "standard",
            "reason": null,
            "date_created": "2026-09-21T17:43:39.000-04:00",
            "amount_refunded_to_payer": 138000,
            "adjustment_amount": 0,
            "unique_sequence_number": null,
            "source": {"id": "1", "name": "Buyer protection", "type": "bpp"},
            "metadata": {},
            "labels": [],
            "partition_details": [],
            "additional_data": null,
            "external_refund_id": null
        }]
    }"#;

    #[test]
    fn real_refunded_payment_reports_its_external_refund() {
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(REAL_REFUNDED_PAYMENT_JSON).unwrap();
        assert_eq!(
            enums::AttemptStatus::from(payment.status.clone()),
            enums::AttemptStatus::Charged
        );
        let activity = payment
            .reported_activity(enums::Currency::ARS)
            .expect("a refunded payment must report its refund");
        assert!(activity.dispute.is_none());
        assert_eq!(activity.refunds.len(), 1);
        let refund = &activity.refunds[0];
        assert_eq!(refund.connector_refund_id, "2222222222");
        assert_eq!(refund.amount, MinorUnit::new(13_800_000));
        assert_eq!(refund.status, enums::RefundStatus::Success);
    }

    #[test]
    fn refunds_that_is_not_an_array_does_not_fail_the_sync() {
        for refunds in [r#"{"id":1}"#, r#""unexpected""#, "null"] {
            let payment: MercadopagoPaymentsResponse = serde_json::from_str(&format!(
                r#"{{"id":1,"status":"approved","transaction_amount":10,"refunds":{refunds}}}"#
            ))
            .unwrap();
            assert!(payment.reported_activity(enums::Currency::ARS).is_none());
        }
    }

    #[test]
    fn no_reported_activity_when_nothing_to_report() {
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(r#"{"id":1,"status":"approved","transaction_amount":100.0}"#)
                .unwrap();
        assert!(payment.reported_activity(enums::Currency::ARS).is_none());
    }

    #[test]
    fn charged_back_status_detail_maps_to_dispute_snapshot() {
        for (status_detail, expected) in [
            ("in_process", enums::DisputeStatus::DisputeOpened),
            ("settled", enums::DisputeStatus::DisputeLost),
            ("reimbursed", enums::DisputeStatus::DisputeWon),
            ("something_else", enums::DisputeStatus::DisputeOpened),
        ] {
            let payment: MercadopagoPaymentsResponse = serde_json::from_str(&format!(
                r#"{{"id":168355689156,"status":"charged_back","status_detail":"{status_detail}",
                    "transaction_amount":250.0}}"#
            ))
            .unwrap();
            let activity = payment.reported_activity(enums::Currency::ARS).unwrap();
            let dispute = activity
                .dispute
                .expect("charged_back must report a dispute");
            assert_eq!(dispute.status, expected, "status_detail={status_detail}");
            assert_eq!(dispute.connector_dispute_id, "168355689156");
            assert_eq!(dispute.stage, enums::DisputeStage::Dispute);
            assert_eq!(dispute.amount, MinorUnit::new(25000));
        }
    }

    #[test]
    fn in_mediation_never_creates_a_dispute() {
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(r#"{"id":1,"status":"in_mediation","transaction_amount":100.0}"#)
                .unwrap();
        assert!(payment.reported_activity(enums::Currency::ARS).is_none());
    }

    // ---- Card charge: anti-fraud industry data (hospitality) -------------------------

    /// Serializes the card charge body by the same path as `get_request_body`.
    fn card_charge_body(metadata: serde_json::Value) -> serde_json::Value {
        card_charge_body_with(Some(metadata), None)
    }

    fn card_charge_body_with(
        metadata: Option<serde_json::Value>,
        frm_metadata: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let router_data = test_support::authorize_router_data(metadata, frm_metadata);
        let amount = FloatMajorUnitForConnector
            .convert(
                router_data.request.minor_amount,
                router_data.request.currency,
            )
            .unwrap();
        let request = MercadopagoPaymentsRequest::try_from(&MercadopagoRouterData::from((
            amount,
            &router_data,
        )))
        .unwrap();
        serde_json::to_value(&request).unwrap()
    }

    /// The metadata PPS sends for a lodging stay, with the given `item`.
    fn stay_metadata(item: serde_json::Value) -> serde_json::Value {
        json!({
            "device_id": "device-1",
            "mercadopago": {
                "payment_method_id": "visa",
                "identification_type": "DNI",
                "identification_number": "30111222",
                "payer": { "first_name": "Ana", "last_name": "Gomez" },
                "item": item
            }
        })
    }

    #[test]
    fn card_charge_sends_the_event_date_given_in_metadata() {
        let body = card_charge_body(stay_metadata(json!({
            "title": "Hotel stay",
            "category_id": "accommodations",
            "event_date": "2026-12-20T00:00:00.000Z"
        })));
        assert_eq!(
            body["additional_info"]["items"][0]["event_date"],
            "2026-12-20T00:00:00.000Z"
        );

        // Flat metadata (no `mercadopago` scope) is read the same way.
        let body = card_charge_body(json!({
            "payment_method_id": "visa",
            "item": { "title": "Hotel stay", "event_date": "2027-01-05T00:00:00.000Z" }
        }));
        assert_eq!(
            body["additional_info"]["items"][0]["event_date"],
            "2027-01-05T00:00:00.000Z"
        );
    }

    #[test]
    fn card_charge_without_an_event_date_keeps_the_request_timestamp() {
        let before = common_utils::date_time::date_as_yyyymmddthhmmssmmmz().unwrap();
        let body = card_charge_body(stay_metadata(json!({ "title": "Hotel stay" })));
        let after = common_utils::date_time::date_as_yyyymmddthhmmssmmmz().unwrap();

        let event_date = body["additional_info"]["items"][0]["event_date"]
            .as_str()
            .expect("an item always carries an event_date");
        // Same fixed-width format, so the text order is the time order.
        assert!(
            before.as_str() <= event_date && event_date <= after.as_str(),
            "{before} <= {event_date} <= {after}"
        );
    }

    /// The `event_date` a card charge sends for the given `item.event_date`.
    fn event_date_sent_for(event_date: serde_json::Value) -> String {
        let body = card_charge_body(stay_metadata(json!({
            "title": "Hotel stay",
            "event_date": event_date
        })));
        body.pointer("/additional_info/items/0/event_date")
            .and_then(serde_json::Value::as_str)
            .expect("an item always carries an event_date")
            .to_string()
    }

    /// The text with every digit replaced by `9`, to compare two timestamps' formats.
    fn timestamp_shape(timestamp: &str) -> String {
        timestamp
            .chars()
            .map(|c| if c.is_ascii_digit() { '9' } else { c })
            .collect()
    }

    #[test]
    fn a_date_only_event_date_is_sent_as_noon_utc_of_that_day() {
        assert_eq!(
            event_date_sent_for(json!("2026-12-20")),
            "2026-12-20T12:00:00.000Z"
        );
        assert_eq!(
            event_date_sent_for(json!(" 2027-01-05 ")),
            "2027-01-05T12:00:00.000Z"
        );
    }

    #[test]
    fn a_normalized_event_date_has_the_request_timestamp_format() {
        let request_timestamp = common_utils::date_time::date_as_yyyymmddthhmmssmmmz().unwrap();
        for event_date in ["2026-12-20", "2026-12-20T14:00:00-03:00"] {
            assert_eq!(
                timestamp_shape(&event_date_sent_for(json!(event_date))),
                timestamp_shape(&request_timestamp),
                "{event_date}"
            );
        }
    }

    #[test]
    fn a_date_time_event_date_keeps_its_instant_in_utc() {
        for (given, sent) in [
            ("2026-12-20T00:00:00.000Z", "2026-12-20T00:00:00.000Z"),
            ("2026-12-20T14:00:00Z", "2026-12-20T14:00:00.000Z"),
            ("2026-12-20T14:00:00-03:00", "2026-12-20T17:00:00.000Z"),
            (
                "2026-12-20T14:00:00.123456+00:00",
                "2026-12-20T14:00:00.123Z",
            ),
            ("2026-12-20T14:00:59.9999Z", "2026-12-20T14:00:59.999Z"),
        ] {
            assert_eq!(event_date_sent_for(json!(given)), sent, "{given}");
        }
    }

    #[test]
    fn an_unusable_event_date_falls_back_to_the_request_timestamp() {
        for event_date in [
            "",
            "   ",
            "next friday",
            "2026-13-45",
            "20/12/2026",
            // A date-time without an offset names no instant.
            "2026-12-20T14:00:00",
        ] {
            let before = common_utils::date_time::date_as_yyyymmddthhmmssmmmz().unwrap();
            let sent = event_date_sent_for(json!(event_date));
            let after = common_utils::date_time::date_as_yyyymmddthhmmssmmmz().unwrap();
            assert!(
                before <= sent && sent <= after,
                "{event_date:?}: {before} <= {sent} <= {after}"
            );
        }
    }

    #[test]
    fn card_charge_sends_the_passenger_given_in_metadata() {
        let body = card_charge_body(stay_metadata(json!({
            "title": "Hotel stay",
            "passenger": {
                "first_name": "Luis",
                "last_name": "Perez",
                "identification": { "type": "CPF", "number": "12345678909" }
            }
        })));
        assert_eq!(
            body["additional_info"]["items"][0]["category_descriptor"],
            json!({
                "passenger": {
                    "first_name": "Luis",
                    "last_name": "Perez",
                    "identification": { "type": "CPF", "number": "12345678909" }
                }
            })
        );
    }

    #[test]
    fn default_passenger_is_the_payer_by_name_only() {
        // The payer's document can be the cardholder's while the name is the guest's (a hotel
        // charging a reservation), so the default passenger never borrows it. A passenger with
        // a document goes only when the metadata gives one.
        let body = card_charge_body(stay_metadata(json!({ "title": "Hotel stay" })));
        assert_eq!(
            body["additional_info"]["items"][0]["category_descriptor"],
            json!({ "passenger": { "first_name": "Ana", "last_name": "Gomez" } })
        );
    }

    #[test]
    fn frm_metadata_card_charge_keeps_its_additional_info() {
        // A caller that sends every Mercado Pago key flat in frm_metadata and no event date or
        // passenger (api2's card flow) gets the item it got before these keys were read.
        let frm_metadata = json!({
            "payment_method_id": "visa",
            "installments": 1,
            "identification_type": "DNI",
            "identification_number": "30111222",
            "device_id": "device-1",
            "payer": { "first_name": "Ana", "last_name": "Gomez" },
            "item": {
                "title": "Reserva #1 - Hotel",
                "description": "Alojamiento para la reserva #1",
                "category_id": "services"
            }
        });
        let body = card_charge_body_with(None, Some(frm_metadata));
        let item = &body["additional_info"]["items"][0];
        assert_eq!(
            item["category_descriptor"],
            json!({ "passenger": { "first_name": "Ana", "last_name": "Gomez" } })
        );
        assert_eq!(item["category_id"], "services");
        assert!(
            item["event_date"]
                .as_str()
                .is_some_and(|date| date.ends_with('Z')),
            "{item}"
        );
        assert_eq!(
            body["payer"]["identification"],
            json!({ "type": "DNI", "number": "30111222" })
        );
    }

    #[test]
    fn card_charge_without_item_keeps_the_previous_additional_info() {
        let body = card_charge_body(json!({
            "mercadopago": {
                "payment_method_id": "visa",
                "identification_type": "DNI",
                "identification_number": "30111222",
                "payer": {
                    "first_name": "Ana",
                    "last_name": "Gomez",
                    "phone": "1144445555",
                    "address": "Calle Falsa 123",
                    "zip_code": "1000"
                }
            }
        }));
        assert_eq!(
            body["additional_info"],
            json!({
                "payer": {
                    "first_name": "Ana",
                    "last_name": "Gomez",
                    "phone": { "number": "1144445555" },
                    "address": { "street_name": "Calle Falsa 123", "zip_code": "1000" }
                }
            })
        );
        assert_eq!(
            body["payer"]["identification"],
            json!({ "type": "DNI", "number": "30111222" })
        );

        let body = card_charge_body(json!({ "payment_method_id": "visa" }));
        assert!(body.get("additional_info").is_none(), "{body}");
    }

    #[test]
    fn an_unexpected_event_date_or_passenger_shape_never_fails_the_charge() {
        // Before these keys were read they were ignored whatever their type; reading them
        // must not turn a charge that used to go through into a configuration error.
        let body = card_charge_body(stay_metadata(json!({
            "title": "Hotel stay",
            "event_date": 20261220,
            "passenger": "Luis Perez"
        })));
        let item = &body["additional_info"]["items"][0];
        assert!(
            item["event_date"]
                .as_str()
                .is_some_and(|date| date.ends_with('Z')),
            "{item}"
        );
        assert_eq!(
            item["category_descriptor"]["passenger"]["first_name"],
            "Ana"
        );
    }

    // ---- Card charge: payment description ---------------------------------------------

    /// The card charge body for the given metadata, request email and request description.
    fn described_card_charge_body(
        metadata: Option<serde_json::Value>,
        frm_metadata: Option<serde_json::Value>,
        email: Option<&str>,
        description: Option<&str>,
    ) -> serde_json::Value {
        let mut router_data = test_support::authorize_router_data(metadata, frm_metadata);
        router_data.request.email =
            email.map(|email| common_utils::pii::Email::try_from(email.to_string()).unwrap());
        router_data.description = description.map(str::to_string);
        card_charge_body_of(&router_data)
    }

    fn card_charge_body_of(router_data: &PaymentsAuthorizeRouterData) -> serde_json::Value {
        let amount = FloatMajorUnitForConnector
            .convert(
                router_data.request.minor_amount,
                router_data.request.currency,
            )
            .unwrap();
        let request = MercadopagoPaymentsRequest::try_from(&MercadopagoRouterData::from((
            amount,
            router_data,
        )))
        .unwrap();
        serde_json::to_value(&request).unwrap()
    }

    /// The top-level `description` a card charge sends for the given request description.
    fn card_charge_description(description: Option<&str>) -> Option<serde_json::Value> {
        described_card_charge_body(
            Some(json!({ "payment_method_id": "visa" })),
            None,
            None,
            description,
        )
        .get("description")
        .cloned()
    }

    #[test]
    fn card_charge_sends_the_request_description() {
        assert_eq!(
            card_charge_description(Some("Reserva #123 - Hotel X")),
            Some(json!("Reserva #123 - Hotel X"))
        );
    }

    #[test]
    fn card_charge_without_a_description_sends_none() {
        assert_eq!(card_charge_description(None), None);
        // An empty description is no description, as in the QR order.
        assert_eq!(card_charge_description(Some("")), None);
    }

    #[test]
    fn card_charge_truncates_a_long_description_on_a_char_boundary() {
        // Two-byte characters: a cut by bytes would split one (or panic).
        assert_eq!(
            card_charge_description(Some(&"ñ".repeat(151))),
            Some(json!("ñ".repeat(150)))
        );
        assert_eq!(
            card_charge_description(Some(&"ñ".repeat(150))),
            Some(json!("ñ".repeat(150)))
        );
    }

    /// The body with `items[0].event_date` (the request timestamp, since api2 sends no date)
    /// replaced by a fixed value, once it is checked to look like one.
    fn with_event_date_placeholder(mut body: serde_json::Value) -> serde_json::Value {
        if let Some(event_date) = body.pointer_mut("/additional_info/items/0/event_date") {
            assert!(
                event_date.as_str().is_some_and(|date| date.ends_with('Z')),
                "{event_date}"
            );
            *event_date = json!("<request timestamp>");
        }
        body
    }

    #[test]
    fn api2_card_charges_only_gain_the_description() {
        // Golden bodies captured from origin/main (9274b22ef6), where the description was
        // dropped, for api2's two card charge shapes (`MercadoPagoGateway::createTransaction`).
        // The description is the only key they may gain.
        let description = Some("Reserva #123 - Hotel X");

        // The full request: `customer_metadata` in metadata, every Mercado Pago key flat in
        // frm_metadata.
        let full = described_card_charge_body(
            Some(json!({
                "installments": 1,
                "country": "AR",
                "city": "Mendoza",
                "email": "guest@example.com",
                "first_name": "Ana",
                "last_name": "Gomez",
                "phone_number": "5492610000000",
                "postal_code": "5500",
                "street1": "Calle 1",
                "state": "M",
                "bin": "450995",
                "psp": { "name": "MercadoPago", "metadata": "mercadopago" },
                "card_network": "Visa"
            })),
            Some(json!({
                "payment_method_id": "visa",
                "installments": 1,
                "identification_type": "DNI",
                "identification_number": "30111222",
                "device_id": "device-1",
                "payer": {
                    "first_name": "Ana",
                    "last_name": "Gomez",
                    "phone": "5492610000000",
                    "address": "Calle 1",
                    "zip_code": "5500"
                },
                "item": {
                    "title": "Reserva #123 - Hotel X",
                    "description": "Alojamiento para la reserva #123 - Hotel X",
                    "category_id": "services"
                },
                "issuer_id": "310",
                "application_fee": 1.0
            })),
            Some("guest@example.com"),
            description,
        );
        assert_eq!(
            with_event_date_placeholder(full),
            json!({
                "transaction_amount": 150.0,
                "token": "card-token-1",
                "description": "Reserva #123 - Hotel X",
                "installments": 1,
                "payment_method_id": "visa",
                "issuer_id": 310,
                "payer": {
                    "email": "guest@example.com",
                    "identification": { "type": "DNI", "number": "30111222" }
                },
                "capture": true,
                "external_reference": "pxs_mp_1",
                "binary_mode": true,
                "additional_info": {
                    "payer": {
                        "first_name": "Ana",
                        "last_name": "Gomez",
                        "phone": { "number": "5492610000000" },
                        "address": { "street_name": "Calle 1", "zip_code": "5500" }
                    },
                    "items": [{
                        "id": "1",
                        "title": "Reserva #123 - Hotel X",
                        "description": "Alojamiento para la reserva #123 - Hotel X",
                        "category_id": "services",
                        "quantity": 1,
                        "unit_price": 150.0,
                        "event_date": "<request timestamp>",
                        "category_descriptor": {
                            "passenger": { "first_name": "Ana", "last_name": "Gomez" }
                        }
                    }]
                },
                "application_fee": 1.0
            })
        );

        // `useMinimalRequest`: fewer keys in both metadata objects.
        let minimal = described_card_charge_body(
            Some(json!({
                "email": "guest@example.com",
                "first_name": "Ana",
                "last_name": "Gomez",
                "bin": "450995",
                "psp": { "name": "MercadoPago", "metadata": "mercadopago" },
                "card_network": "Visa"
            })),
            Some(json!({
                "payment_method_id": "visa",
                "installments": 1,
                "identification_type": "DNI",
                "identification_number": "30111222",
                "device_id": "device-1",
                "application_fee": 1.0
            })),
            Some("guest@example.com"),
            description,
        );
        assert_eq!(
            minimal,
            json!({
                "transaction_amount": 150.0,
                "token": "card-token-1",
                "description": "Reserva #123 - Hotel X",
                "installments": 1,
                "payment_method_id": "visa",
                "payer": {
                    "email": "guest@example.com",
                    "identification": { "type": "DNI", "number": "30111222" }
                },
                "capture": true,
                "external_reference": "pxs_mp_1",
                "binary_mode": true,
                "application_fee": 1.0
            })
        );
    }

    // ---- Card tokenization: cardholder name ------------------------------------------

    fn tokenized_holder_name(
        holder_name: Option<&str>,
        address: PaymentAddress,
        frm_metadata: Option<serde_json::Value>,
    ) -> String {
        let router_data =
            test_support::tokenization_router_data(holder_name, address, frm_metadata);
        let request = MercadopagoTokenRequest::try_from(&router_data).unwrap();
        request.cardholder.name.peek().clone()
    }

    fn payer_frm_metadata() -> Option<serde_json::Value> {
        Some(json!({
            "mercadopago": { "payer": { "first_name": "Marta", "last_name": "Lopez" } }
        }))
    }

    #[test]
    fn tokenization_sends_the_card_holder_name_as_given() {
        assert_eq!(
            tokenized_holder_name(
                Some("ANA GOMEZ"),
                test_support::billing("Luis", "Perez"),
                payer_frm_metadata()
            ),
            "ANA GOMEZ"
        );
        // A blank name goes as given, as it always did.
        assert_eq!(
            tokenized_holder_name(
                Some("  "),
                test_support::billing("Luis", "Perez"),
                payer_frm_metadata()
            ),
            "  "
        );
    }

    #[test]
    fn tokenization_without_a_holder_name_keeps_sending_the_sandbox_name() {
        // Neither the billing name nor the payer name replaces it: a card stored without a
        // holder reaches this from api2, and what those charges send is api2's decision.
        assert_eq!(
            tokenized_holder_name(
                None,
                test_support::billing("Luis", "Perez"),
                payer_frm_metadata()
            ),
            "APRO"
        );
        assert_eq!(
            tokenized_holder_name(None, PaymentAddress::default(), None),
            "APRO"
        );
    }

    // ---- Card 3DS: request flags, challenge page, status mapping, CompleteAuthorize ----

    const CHALLENGE_URL: &str =
        "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges";
    const COMPLETE_URL: &str =
        "https://hyperswitch.example.com/payments/pay_1/merchant_1/authorize/complete?x=1&y=\"2\"";

    /// A payment waiting for its 3DS challenge, as `POST /v1/payments` answers it.
    const CHALLENGE_PAYMENT_JSON: &str = r#"{
        "id": 123456789,
        "status": "pending",
        "status_detail": "pending_challenge",
        "external_reference": "pxs_mp_1",
        "three_ds_info": {
            "external_resource_url": "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
            "creq": "eyJ0aHJlZURTU2VydmVyVHJhbnNJRCI6IjEyMyJ9"
        },
        "payment_method": {"id": "visa", "type": "credit_card", "data": {"threeds": "CHALLENGE"}}
    }"#;

    /// A card charge with the given authentication type, capture method and complete-authorize
    /// URL (everything else as `test_support::authorize_router_data` builds it).
    fn three_ds_router_data(
        metadata: serde_json::Value,
        auth_type: enums::AuthenticationType,
        capture_method: Option<enums::CaptureMethod>,
        complete_authorize_url: Option<&str>,
    ) -> PaymentsAuthorizeRouterData {
        let mut router_data = test_support::authorize_router_data(Some(metadata), None);
        router_data.auth_type = auth_type;
        router_data.request.capture_method = capture_method;
        router_data.request.complete_authorize_url =
            complete_authorize_url.map(|url| Secret::new(url.to_string()));
        router_data
    }

    /// The Authorize body through `MercadopagoAuthorizeRequest`, as `get_request_body` builds it.
    fn authorize_body_of(router_data: &PaymentsAuthorizeRouterData) -> serde_json::Value {
        let amount = FloatMajorUnitForConnector
            .convert(
                router_data.request.minor_amount,
                router_data.request.currency,
            )
            .unwrap();
        let request = MercadopagoAuthorizeRequest::try_from(&MercadopagoRouterData::from((
            amount,
            router_data,
        )))
        .unwrap();
        serde_json::to_value(&request).unwrap()
    }

    fn serialized_payment_request(
        auth_type: enums::AuthenticationType,
        capture_method: Option<enums::CaptureMethod>,
    ) -> serde_json::Value {
        authorize_body_of(&three_ds_router_data(
            json!({ "payment_method_id": "visa" }),
            auth_type,
            capture_method,
            None,
        ))
    }

    fn authorize_with(
        json: &str,
        complete_authorize_url: Option<&str>,
    ) -> Result<PaymentsAuthorizeRouterData, error_stack::Report<errors::ConnectorError>> {
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(json).unwrap();
        RouterData::try_from(ResponseRouterData {
            response: MercadopagoAuthorizeResponse::Payment(Box::new(payment)),
            data: three_ds_router_data(
                json!({ "payment_method_id": "visa" }),
                enums::AuthenticationType::ThreeDs,
                Some(enums::CaptureMethod::Automatic),
                complete_authorize_url,
            ),
            http_code: 201,
        })
    }

    #[test]
    fn three_ds_automatic_capture_requests_optional_3ds_without_binary_mode() {
        // No capture method is an automatic capture too.
        for capture_method in [None, Some(enums::CaptureMethod::Automatic)] {
            let body =
                serialized_payment_request(enums::AuthenticationType::ThreeDs, capture_method);
            assert_eq!(body["three_d_secure_mode"], "optional");
            assert_eq!(body["binary_mode"], false);
            assert_eq!(body["capture"], true);
        }
    }

    #[test]
    fn no_three_ds_request_is_unchanged() {
        for capture_method in [
            None,
            Some(enums::CaptureMethod::Automatic),
            Some(enums::CaptureMethod::Manual),
        ] {
            let body =
                serialized_payment_request(enums::AuthenticationType::NoThreeDs, capture_method);
            assert!(body.get("three_d_secure_mode").is_none());
            assert_eq!(body["binary_mode"], true);
        }
    }

    #[test]
    fn three_ds_with_manual_capture_keeps_the_legacy_request() {
        // MP does not support 3DS with capture=false: the body is the no-3DS one, byte for byte.
        let body = serialized_payment_request(
            enums::AuthenticationType::ThreeDs,
            Some(enums::CaptureMethod::Manual),
        );
        assert!(body.get("three_d_secure_mode").is_none());
        assert_eq!(body["binary_mode"], true);
        assert_eq!(body["capture"], false);
        assert_eq!(
            body,
            serialized_payment_request(
                enums::AuthenticationType::NoThreeDs,
                Some(enums::CaptureMethod::Manual),
            )
        );
    }

    #[test]
    fn three_ds_card_charge_only_changes_the_3ds_keys() {
        // A full lodging charge: with 3DS the body differs from the no-3DS one only in
        // `three_d_secure_mode` (added) and `binary_mode` (false).
        let metadata = stay_metadata(json!({
            "title": "Reserva #123 - Hotel X",
            "category_id": "services",
            "event_date": "2026-12-20"
        }));
        let body_for = |auth_type| {
            authorize_body_of(&three_ds_router_data(
                metadata.clone(),
                auth_type,
                Some(enums::CaptureMethod::Automatic),
                Some(COMPLETE_URL),
            ))
        };
        let plain = body_for(enums::AuthenticationType::NoThreeDs);
        let mut three_ds = body_for(enums::AuthenticationType::ThreeDs);

        assert!(plain.get("three_d_secure_mode").is_none());
        assert_eq!(plain["binary_mode"], true);
        let fields = three_ds.as_object_mut().unwrap();
        assert_eq!(
            fields.remove("three_d_secure_mode"),
            Some(json!("optional"))
        );
        assert_eq!(
            fields.insert("binary_mode".to_string(), json!(true)),
            Some(json!(false))
        );
        assert_eq!(three_ds, plain);
    }

    #[test]
    fn checkout_pro_preference_is_unchanged_by_three_ds() {
        // Mercado Pago runs 3DS on its own hosted page: the preference never asks for it.
        let preference_for = |auth_type| {
            let mut router_data = three_ds_router_data(
                json!({ "payment_method_id": "visa" }),
                auth_type,
                Some(enums::CaptureMethod::Automatic),
                Some(COMPLETE_URL),
            );
            router_data.request.payment_method_data =
                PaymentMethodData::Wallet(WalletData::MercadoPagoCheckoutPro {});
            router_data.payment_method = enums::PaymentMethod::Wallet;
            authorize_body_of(&router_data)
        };
        let three_ds = preference_for(enums::AuthenticationType::ThreeDs);
        assert!(
            three_ds.get("items").is_some(),
            "a preference body: {three_ds}"
        );
        assert!(three_ds.get("three_d_secure_mode").is_none());
        assert_eq!(
            three_ds,
            preference_for(enums::AuthenticationType::NoThreeDs)
        );
    }

    #[test]
    fn pending_challenge_authorize_renders_the_iframe_page() {
        let result = authorize_with(CHALLENGE_PAYMENT_JSON, Some(COMPLETE_URL)).unwrap();
        assert_eq!(result.status, enums::AttemptStatus::AuthenticationPending);
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                ..
            } => {
                assert!(matches!(
                    resource_id,
                    ResponseId::ConnectorTransactionId(ref id) if id == "123456789"
                ));
                let Some(RedirectForm::Html { html_data }) = *redirection_data else {
                    panic!("expected an Html redirect form");
                };
                let html_data = html_data.peek();
                assert!(html_data.contains(&format!(
                    r#"action="{CHALLENGE_URL}" target="mercadopagoChallengeFrame""#
                )));
                assert!(html_data
                    .contains(r#"name="creq" value="eyJ0aHJlZURTU2VydmVyVHJhbnNJRCI6IjEyMyJ9""#));
                assert!(html_data.contains(r#"href="https://hyperswitch.example.com/payments/pay_1/merchant_1/authorize/complete?x=1&amp;y=&quot;2&quot;""#));
                // The JS copy of the URL is a string literal, not raw HTML.
                assert!(html_data.contains(
                    r#"var completeUrl = "https://hyperswitch.example.com/payments/pay_1/merchant_1/authorize/complete?x=1\u0026y=\"2\"";"#
                ));
                assert!(html_data.contains(r#"var allowedOrigins = "https://api.mercadopago.com,https://www.mercadopago.com".split(",");"#));
                assert!(html_data.contains("allowedOrigins.indexOf(event.origin) === -1"));
                assert!(html_data.contains(r#"data.status !== "COMPLETE""#));
                assert!(html_data.contains("window.setTimeout(goToComplete, 3000);"));
                assert!(html_data.contains("}, 60000);"));
                assert!(!html_data.contains("src=\"http"));
            }
            other => panic!("expected a TransactionResponse, got {other:?}"),
        }
    }

    #[test]
    fn challenge_page_escapes_hostile_values() {
        let page = build_challenge_page(
            "https://acs.example.com/x\"><script>alert(1)</script>",
            "a\"><img src=x onerror=alert(1)>",
            "https://h.example.com/c?a=</script><script>alert(2)</script>",
        );
        assert!(!page.contains("<script>alert"));
        assert!(!page.contains("<img src=x"));
        assert!(!page.contains("</script><script>"));
    }

    #[test]
    fn pending_challenge_with_a_non_https_url_fails_the_attempt() {
        for bad_url in [
            "http://api.mercadopago.com/browser-challenges",
            "javascript:alert(1)",
            "not a url",
        ] {
            let json = CHALLENGE_PAYMENT_JSON.replace(CHALLENGE_URL, bad_url);
            let result = authorize_with(&json, Some(COMPLETE_URL)).unwrap();
            assert_eq!(result.status, enums::AttemptStatus::Failure, "{bad_url}");
            let error = result.response.unwrap_err();
            assert_eq!(error.code, "invalid_3ds_challenge");
            assert_eq!(error.connector_transaction_id.as_deref(), Some("123456789"));
        }
    }

    #[test]
    fn pending_challenge_without_a_complete_authorize_url_is_an_error() {
        let error = authorize_with(CHALLENGE_PAYMENT_JSON, None).unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::MissingRequiredField { field_name }
                if field_name == "complete_authorize_url"
        ));
    }

    #[test]
    fn frictionless_approved_authorize_has_no_redirect() {
        let result = authorize_with(
            r#"{"id":1,"status":"approved","status_detail":"accredited",
                "authorization_code":"180644"}"#,
            Some(COMPLETE_URL),
        )
        .unwrap();
        assert_eq!(result.status, enums::AttemptStatus::Charged);
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                redirection_data,
                connector_metadata,
                ..
            } => {
                assert!(redirection_data.is_none());
                // The receipt is kept, as without 3DS.
                assert_eq!(
                    connector_metadata,
                    payment_receipt(
                        r#"{"id":1,"status":"approved","authorization_code":"180644"}"#
                    )
                );
            }
            other => panic!("expected a TransactionResponse, got {other:?}"),
        }
    }

    /// The connector metadata a plain payment of this JSON maps to (its receipt).
    fn payment_receipt(json: &str) -> Option<serde_json::Value> {
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(json).unwrap();
        payment.receipt_metadata()
    }

    #[test]
    fn rejected_3ds_challenge_is_a_failure_with_the_status_detail_as_code() {
        let json = r#"{"id":1,"status":"rejected","status_detail":"cc_rejected_3ds_challenge",
            "payment_method":{"data":{"threeds":"NOT_AUTHENTICATED"}}}"#;
        let result = authorize_with(json, Some(COMPLETE_URL)).unwrap();
        assert_eq!(result.status, enums::AttemptStatus::Failure);
        let error = result.response.unwrap_err();
        assert_eq!(error.code, "cc_rejected_3ds_challenge");
        assert_eq!(
            error.message,
            "Payment rejected for not passing 3DS challenge"
        );
    }

    fn psync_router_data() -> RouterData<PSync, PaymentsSyncData, PaymentsResponseData> {
        let request = PaymentsSyncData {
            connector_transaction_id: ResponseId::ConnectorTransactionId("123456789".to_string()),
            currency: enums::Currency::ARS,
            amount: MinorUnit::new(test_support::MINOR_AMOUNT),
            ..Default::default()
        };
        let mut router_data = test_support::router_data(request, None, PaymentAddress::default());
        router_data.auth_type = enums::AuthenticationType::ThreeDs;
        router_data
    }

    #[test]
    fn psync_pending_challenge_is_authentication_pending_without_a_redirect() {
        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(CHALLENGE_PAYMENT_JSON).unwrap();
        let result: RouterData<PSync, PaymentsSyncData, PaymentsResponseData> =
            RouterData::try_from(ResponseRouterData {
                response: MercadopagoPSyncResponse::Payment(Box::new(payment)),
                data: psync_router_data(),
                http_code: 200,
            })
            .unwrap();
        assert_eq!(result.status, enums::AttemptStatus::AuthenticationPending);
        match result.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                redirection_data, ..
            } => assert!(redirection_data.is_none()),
            other => panic!("expected a TransactionResponse, got {other:?}"),
        }
    }

    #[test]
    fn plain_pending_payments_stay_pending() {
        for status_detail in ["pending_waiting_payment", "pending_contingency"] {
            let payment: MercadopagoPaymentsResponse = serde_json::from_str(&format!(
                r#"{{"id":1,"status":"pending","status_detail":"{status_detail}"}}"#
            ))
            .unwrap();
            assert_eq!(payment.attempt_status(), enums::AttemptStatus::Pending);
        }
        // `in_process` (manual review, possible once binary mode is off) stays pending too.
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(
            r#"{"id":1,"status":"in_process","status_detail":"pending_review_manual"}"#,
        )
        .unwrap();
        assert_eq!(payment.attempt_status(), enums::AttemptStatus::Pending);
    }

    fn complete_authorize_with(json: &str) -> PaymentsCompleteAuthorizeRouterData {
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(json).unwrap();
        RouterData::try_from(ResponseRouterData {
            response: payment,
            data: test_support::complete_authorize_router_data("123456789"),
            http_code: 200,
        })
        .unwrap()
    }

    #[test]
    fn complete_authorize_maps_the_payment_status() {
        let approved = complete_authorize_with(
            r#"{"id":1,"status":"approved","status_detail":"accredited",
                "payment_method":{"data":{"threeds":"AUTHENTICATED"}}}"#,
        );
        assert_eq!(approved.status, enums::AttemptStatus::Charged);

        let rejected = complete_authorize_with(
            r#"{"id":1,"status":"rejected","status_detail":"cc_rejected_3ds_challenge"}"#,
        );
        assert_eq!(rejected.status, enums::AttemptStatus::Failure);
        assert_eq!(
            rejected.response.unwrap_err().code,
            "cc_rejected_3ds_challenge"
        );
    }

    /// The 3DS outcome the connector hands the router to store as the card's authentication data.
    fn reported_three_ds(
        connector_response: Option<ConnectorResponseData>,
    ) -> Option<serde_json::Value> {
        match connector_response?.additional_payment_method_data? {
            AdditionalPaymentMethodConnectorResponse::Card {
                authentication_data,
                ..
            } => authentication_data,
            other => panic!("expected card data, got {other:?}"),
        }
    }

    fn psync_with(json: &str) -> RouterData<PSync, PaymentsSyncData, PaymentsResponseData> {
        RouterData::try_from(ResponseRouterData {
            response: MercadopagoPSyncResponse::Payment(Box::new(
                serde_json::from_str(json).unwrap(),
            )),
            data: psync_router_data(),
            http_code: 200,
        })
        .unwrap()
    }

    #[test]
    fn the_3ds_outcome_is_reported_on_every_payment_response() {
        let frictionless = authorize_with(
            r#"{"id":1,"status":"approved","status_detail":"accredited",
                "payment_method":{"data":{"threeds":"AUTHENTICATED"}}}"#,
            None,
        )
        .unwrap();
        assert_eq!(
            reported_three_ds(frictionless.connector_response),
            Some(json!({"threeds": "AUTHENTICATED"}))
        );

        let challenge = authorize_with(CHALLENGE_PAYMENT_JSON, Some(COMPLETE_URL)).unwrap();
        assert_eq!(
            reported_three_ds(challenge.connector_response),
            Some(json!({"threeds": "CHALLENGE"}))
        );

        let failed = complete_authorize_with(
            r#"{"id":1,"status":"rejected","status_detail":"cc_rejected_3ds_challenge",
                "payment_method":{"data":{"threeds":"NOT_AUTHENTICATED"}}}"#,
        );
        assert_eq!(
            reported_three_ds(failed.connector_response),
            Some(json!({"threeds": "NOT_AUTHENTICATED"}))
        );

        let synced = psync_with(
            r#"{"id":1,"status":"approved","payment_method":{"data":{"threeds":"AUTHENTICATED"}}}"#,
        );
        assert_eq!(
            reported_three_ds(synced.connector_response),
            Some(json!({"threeds": "AUTHENTICATED"}))
        );
    }

    #[test]
    fn a_payment_without_a_3ds_outcome_reports_none() {
        for json in [
            r#"{"id":1,"status":"approved"}"#,
            r#"{"id":1,"status":"approved","payment_method":{"id":"visa"}}"#,
            r#"{"id":1,"status":"approved","payment_method":{"data":{}}}"#,
            r#"{"id":1,"status":"approved","payment_method":{"data":{"threeds":null}}}"#,
            r#"{"id":1,"status":"approved","payment_method":{"data":{"threeds":"  "}}}"#,
        ] {
            assert!(psync_with(json).connector_response.is_none(), "{json}");
        }
    }

    #[test]
    fn an_unexpected_3ds_outcome_is_reported_without_its_value() {
        let too_long = "A".repeat(33);
        for value in [
            "4111111111111111",
            "payer@example.com",
            "APP_USR-123-secret",
            "AUTHENTICATED<script>",
            too_long.as_str(),
        ] {
            let json = json!({"id": 1, "status": "approved",
                "payment_method": {"data": {"threeds": value}}})
            .to_string();
            let connector_response = psync_with(&json).connector_response;
            assert!(
                !format!("{connector_response:?}").contains(value),
                "{value}"
            );
            assert_eq!(
                reported_three_ds(connector_response),
                Some(json!({"threeds": "unrecognized"})),
                "{value}"
            );
        }
    }

    #[test]
    fn complete_authorize_still_pending_challenge_stays_authentication_pending() {
        let still_pending = complete_authorize_with(CHALLENGE_PAYMENT_JSON);
        assert_eq!(
            still_pending.status,
            enums::AttemptStatus::AuthenticationPending
        );
        match still_pending.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                redirection_data, ..
            } => assert!(redirection_data.is_none()),
            other => panic!("expected a TransactionResponse, got {other:?}"),
        }
    }

    #[test]
    fn three_ds_fields_are_optional_when_parsing_a_payment() {
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(
            r#"{"id":1,"status":"approved","three_ds_info":null,"payment_method":{"id":"visa"}}"#,
        )
        .unwrap();
        assert!(payment.three_ds_info.is_none());
        assert!(payment.payment_method.unwrap().data.is_none());

        let payment: MercadopagoPaymentsResponse =
            serde_json::from_str(CHALLENGE_PAYMENT_JSON).unwrap();
        assert_eq!(
            payment
                .payment_method
                .and_then(|method| method.data)
                .and_then(|data| data.threeds)
                .as_deref(),
            Some("CHALLENGE")
        );
    }

    #[test]
    fn unexpected_3ds_shapes_never_fail_the_payment_parse() {
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(
            r#"{"id":1,"status":"approved","three_ds_info":"x","payment_method":"visa"}"#,
        )
        .expect("a bad 3DS shape must not fail the sync");
        assert!(payment.three_ds_info.is_none());
        assert!(payment.payment_method.is_none());
        assert_eq!(payment.attempt_status(), enums::AttemptStatus::Charged);
    }

    // ---- Card 3DS: hostile values in the challenge page and the challenge URL guard -------

    fn decode_html(value: &str) -> String {
        value
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&")
    }

    /// Raw text of the attribute that starts right after `prefix` (up to the next `"`).
    fn attribute_after<'a>(page: &'a str, prefix: &str) -> &'a str {
        let start = page
            .find(prefix)
            .unwrap_or_else(|| panic!("{prefix} in page"))
            + prefix.len();
        let end = page[start..].find('"').expect("closing quote") + start;
        &page[start..end]
    }

    fn count(haystack: &str, needle: &str) -> usize {
        haystack.matches(needle).count()
    }

    /// Asserts the page has exactly the expected structure and that every embedded value
    /// round-trips to the original (no breakout of attribute, text or script context).
    fn assert_structure_holds(page: &str, url: &str, creq: &str, complete: &str) {
        let lower = page.to_lowercase();
        assert_eq!(count(&lower, "<script"), 1, "one script tag: {page}");
        assert_eq!(count(&lower, "</script"), 1, "one script close: {page}");
        assert_eq!(count(&lower, "<form"), 1, "one form: {page}");
        assert_eq!(count(&lower, "<input"), 1, "one input: {page}");
        assert_eq!(count(&lower, "<iframe"), 1, "one iframe: {page}");
        assert_eq!(count(&lower, "<a "), 1, "one link: {page}");
        assert_eq!(count(&lower, "<img"), 0, "no img: {page}");
        assert_eq!(count(&lower, "<!--"), 0, "no comment open: {page}");

        let action = attribute_after(page, r#"method="post" action=""#);
        assert!(
            !action.contains(['<', '>', '\'']),
            "raw char in action: {action}"
        );
        assert_eq!(decode_html(action), url);
        let value = attribute_after(page, r#"name="creq" value=""#);
        assert!(
            !value.contains(['<', '>', '\'']),
            "raw char in creq: {value}"
        );
        assert_eq!(decode_html(value), creq);
        let href = attribute_after(page, r#"<a href=""#);
        assert!(!href.contains(['<', '>', '\'']), "raw char in href: {href}");
        assert_eq!(decode_html(href), complete);

        let script_start = lower.find("<script").unwrap();
        let script_end = lower.find("</script").unwrap();
        let script = &page[script_start..script_end];
        assert!(
            !script[1..].contains('<'),
            "raw < inside the script: {script}"
        );
        assert!(!script.contains('\u{2028}') && !script.contains('\u{2029}'));
        let literal_start = script.find("var completeUrl = ").unwrap() + "var completeUrl = ".len();
        let literal_end = script[literal_start..].find(";\n").unwrap() + literal_start;
        let literal = &script[literal_start..literal_end];
        assert!(
            literal.starts_with('"') && literal.ends_with('"'),
            "{literal}"
        );
        // A backtick inside a double-quoted literal is plain text (no template literal).
        assert!(
            !literal.contains(['\n', '\r', '&']),
            "raw char in literal: {literal}"
        );
        let decoded: String = serde_json::from_str(literal).expect("a JSON string literal");
        assert_eq!(decoded, complete, "completeUrl literal round-trips");
        // The only navigation the script makes: its own browsing context, never `window.top`.
        assert_eq!(count(script, "location"), 1, "one navigation: {script}");
        assert!(script.contains("window.location.href = completeUrl;"));
        assert!(!script.contains("window.top"), "{script}");
    }

    const HOSTILE_CREQS: [&str; 9] = [
        "eyJ0aHJlZURTU2VydmVyVHJhbnNJRCI6IjEyMyJ9",
        "\"><script>window.__pwned=1</script>",
        "'><img src=x onerror=window.__pwned=2>",
        "</script><script>window.__pwned=3</script>",
        "`${window.__pwned=4}` & &amp; &quot; &#39; &lt;",
        "a\nb\r\nc\u{2028}d\u{2029}e\u{0}f",
        "<!--<script>",
        "]]><![CDATA[",
        " \t ",
    ];

    const HOSTILE_COMPLETE_URLS: [&str; 9] = [
        COMPLETE_URL,
        "https://router.example.com/payments/pay_1/merchant_1/redirect/complete/mercadopago",
        "https://router.example.com/c?a=</script><script>window.__pwned=5</script>",
        "https://router.example.com/\";window.__pwned=6;//",
        "https://router.example.com/'+(window.__pwned=7)+'",
        "https://router.example.com/`${window.__pwned=8}`",
        "https://router.example.com/a\nwindow.__pwned=9\u{2028}x\u{2029}",
        "https://router.example.com/<!--<script>",
        "https://router.example.com/\\\";window.__pwned=10;//",
    ];

    /// Challenge URLs that render (https, on a domain, no userinfo) carrying hostile characters,
    /// on Mercado Pago and on an issuer's ACS.
    const HOSTILE_HTTPS_URLS: [&str; 8] = [
        "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
        "https://api.mercadopago.com/x\"><script>window.__pwned=11</script>",
        "https://api.mercadopago.com/x' onload='window.__pwned=12",
        "https://www.mercadopago.com/x?a=1&b=<b>`",
        "https://acs-public.tp.mastercard.com/api/v1/browser_challenges",
        "https://acs.example.com/x\"><script>window.__pwned=11</script>",
        "https://acs.example.com/x' onload='window.__pwned=12",
        "https://acs.example.com/x?a=1&b=<b>`",
    ];

    #[test]
    fn hostile_values_never_break_out_of_the_challenge_page() {
        for url in HOSTILE_HTTPS_URLS {
            for creq in HOSTILE_CREQS {
                for complete in HOSTILE_COMPLETE_URLS {
                    let page = build_challenge_page(url, creq, complete);
                    assert_structure_holds(&page, url, creq, complete);
                }
            }
        }
    }

    #[test]
    fn challenge_page_copy_follows_the_browser_language() {
        let page = build_challenge_page(
            "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
            "creq-value",
            "https://router.example.com/payments/pay_1/complete",
        );
        // English is the markup default; Spanish and Portuguese are swapped in from the
        // browser language, written as JavaScript escapes so the page encoding never matters.
        assert!(page.contains(r#"<html lang="en">"#), "{page}");
        assert!(page.contains(
            r#"<p id="mercadopagoWaiting">Verifying your card, please wait&hellip;</p>"#
        ));
        assert!(page.contains(r#"id="mercadopagoContinueLink">Continue</a>"#));
        assert!(page.contains(
            r#"es: ["Verificando tu tarjeta", "Estamos verificando tu tarjeta, espera un momento\u2026", "Continuar", "Verificaci\u00f3n 3-D Secure"]"#
        ));
        assert!(page.contains(
            r#"pt: ["Verificando seu cart\u00e3o", "Estamos verificando seu cart\u00e3o, aguarde um momento\u2026", "Continuar", "Verifica\u00e7\u00e3o 3-D Secure"]"#
        ));
        assert!(page.contains("navigator.languages"));
        assert!(page.is_ascii(), "copy is escaped, the page stays ASCII");
    }

    /// The connector's real Authorize handling (`handle_response`) of a pending challenge with
    /// the given `three_ds_info`.
    fn handle_challenge(
        three_ds_info: serde_json::Value,
    ) -> Result<PaymentsAuthorizeRouterData, error_stack::Report<errors::ConnectorError>> {
        let mut router_data = test_support::authorize_router_data(
            Some(json!({ "payment_method_id": "master" })),
            None,
        );
        router_data.auth_type = enums::AuthenticationType::ThreeDs;
        router_data.request.complete_authorize_url = Some(Secret::new(COMPLETE_URL.to_string()));
        let body = json!({
            "id": 123456789_i64,
            "status": "pending",
            "status_detail": "pending_challenge",
            "external_reference": "pxs_mp_1",
            "three_ds_info": three_ds_info,
            "payment_method": {"id": "master", "type": "credit_card", "data": {"threeds": "CHALLENGE"}}
        });
        hyperswitch_interfaces::api::ConnectorIntegration::<
            Authorize,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >::handle_response(
            crate::connectors::Mercadopago::new(),
            &router_data,
            None,
            hyperswitch_interfaces::types::Response {
                headers: None,
                response: body.to_string().into_bytes().into(),
                status_code: 201,
            },
        )
    }

    /// Outcome of the Authorize handling: the page's form action when it renders, otherwise
    /// the attempt status and error code.
    fn challenge_outcome(three_ds_info: serde_json::Value) -> String {
        match handle_challenge(three_ds_info) {
            Err(report) => format!("Err({:?})", report.current_context()),
            Ok(router_data) => match router_data.response {
                Err(error) => format!("{:?} code={}", router_data.status, error.code),
                Ok(PaymentsResponseData::TransactionResponse {
                    redirection_data, ..
                }) => match *redirection_data {
                    Some(RedirectForm::Html { html_data }) => format!(
                        "{:?} RENDERED action={}",
                        router_data.status,
                        decode_html(attribute_after(
                            html_data.peek(),
                            r#"method="post" action=""#
                        ))
                    ),
                    other => format!("{:?} redirect={other:?}", router_data.status),
                },
                Ok(other) => format!("{:?} {other:?}", router_data.status),
            },
        }
    }

    const UNUSABLE_CHALLENGE: &str = "Failure code=invalid_3ds_challenge";

    #[test]
    fn only_https_challenge_urls_on_a_domain_render() {
        let creq = "eyJjcmVxIjoxfQ";
        let must_fail = [
            "http://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
            "javascript:alert(1)",
            " javascript:alert(1)",
            "\tjava\nscript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "//api.mercadopago.com/cardholder_authenticator",
            "/cardholder_authenticator",
            "",
            "ftp://api.mercadopago.com/x",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
            "blob:https://api.mercadopago.com/1",
            "https://",
            // https, but with userinfo or on an IP address instead of a domain.
            "https://user:pw@evil.example/x",
            "https://user:pw@api.mercadopago.com/x",
            "https://user@api.mercadopago.com/x",
            "https://127.0.0.1/x",
            "https://[::1]/x",
        ];
        for url in must_fail {
            assert_eq!(
                challenge_outcome(json!({"external_resource_url": url, "creq": creq})),
                UNUSABLE_CHALLENGE,
                "{url:?}"
            );
        }

        // What renders is the URL as parsed: the browser posts to exactly the checked host.
        let must_render = [
            (
                "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
                "https://api.mercadopago.com/cardholder_authenticator/v2/prod/browser-challenges",
            ),
            (
                "HTTPS://API.MERCADOPAGO.COM/cardholder_authenticator",
                "https://api.mercadopago.com/cardholder_authenticator",
            ),
            (
                " https://api.mercadopago.com/x ",
                "https://api.mercadopago.com/x",
            ),
            (
                "https:///api.mercadopago.com/x",
                "https://api.mercadopago.com/x",
            ),
            ("https://mercadopago.com/x", "https://mercadopago.com/x"),
            (
                "https://www.mercadopago.com/x?a=1",
                "https://www.mercadopago.com/x?a=1",
            ),
            // In production the challenge is the issuer's ACS, on the bank's or the card
            // network's domain: Mercado Pago's 3DS guide shows a Mastercard ACS URL.
            (
                "https://acs-public.tp.mastercard.com/api/v1/browser_challenges",
                "https://acs-public.tp.mastercard.com/api/v1/browser_challenges",
            ),
            ("https://evil.example.com/x", "https://evil.example.com/x"),
            (
                "https://api.mercadopago.com.evil.example/x",
                "https://api.mercadopago.com.evil.example/x",
            ),
            (
                "https:\\\\evil.example.com\\x",
                "https://evil.example.com/x",
            ),
        ];
        for (url, action) in must_render {
            assert_eq!(
                challenge_outcome(json!({"external_resource_url": url, "creq": creq})),
                format!("AuthenticationPending RENDERED action={action}"),
                "{url:?}"
            );
        }
    }

    #[test]
    fn hostile_challenge_urls_render_a_sound_page() {
        let creq = "eyJjcmVxIjoxfQ";
        for url in HOSTILE_HTTPS_URLS {
            let handled = handle_challenge(json!({"external_resource_url": url, "creq": creq}))
                .expect("the challenge is handled");
            assert_eq!(handled.status, enums::AttemptStatus::AuthenticationPending);
            let Ok(PaymentsResponseData::TransactionResponse {
                redirection_data, ..
            }) = handled.response
            else {
                panic!("expected a TransactionResponse for {url:?}");
            };
            let Some(RedirectForm::Html { html_data }) = *redirection_data else {
                panic!("expected an Html redirect form for {url:?}");
            };
            let parsed = url::Url::parse(url).unwrap();
            assert_structure_holds(html_data.peek(), parsed.as_str(), creq, COMPLETE_URL);
        }
    }

    #[test]
    fn authorize_with_an_unusable_three_ds_info_fails_instead_of_waiting() {
        // Absent, null, not an object, or dropped by the lenient parse (a bad `creq` type):
        // the buyer could never be shown the challenge.
        for three_ds_info in [
            serde_json::Value::Null,
            json!("x"),
            json!([]),
            json!({"external_resource_url": "https://api.mercadopago.com/x", "creq": 5}),
            json!({"creq": "eyJjcmVxIjoxfQ"}),
            json!({"external_resource_url": "https://api.mercadopago.com/x"}),
            json!({"external_resource_url": "https://api.mercadopago.com/x", "creq": null}),
        ] {
            assert_eq!(
                challenge_outcome(three_ds_info.clone()),
                UNUSABLE_CHALLENGE,
                "{three_ds_info}"
            );
        }
        let handled = handle_challenge(serde_json::Value::Null).unwrap();
        let error = handled.response.unwrap_err();
        assert_eq!(error.connector_transaction_id.as_deref(), Some("123456789"));
        assert_eq!(error.attempt_status, Some(enums::AttemptStatus::Failure));

        // Only Authorize fails it: a sync or the buyer's return keeps waiting for the
        // outcome, as before.
        let payment: MercadopagoPaymentsResponse = serde_json::from_str(
            r#"{"id":123456789,"status":"pending","status_detail":"pending_challenge",
                "three_ds_info":null}"#,
        )
        .unwrap();
        let synced: RouterData<PSync, PaymentsSyncData, PaymentsResponseData> =
            RouterData::try_from(ResponseRouterData {
                response: MercadopagoPSyncResponse::Payment(Box::new(payment.clone())),
                data: psync_router_data(),
                http_code: 200,
            })
            .unwrap();
        assert_eq!(synced.status, enums::AttemptStatus::AuthenticationPending);
        assert!(synced.response.is_ok());
        let completed: PaymentsCompleteAuthorizeRouterData =
            RouterData::try_from(ResponseRouterData {
                response: payment,
                data: test_support::complete_authorize_router_data("123456789"),
                http_code: 200,
            })
            .unwrap();
        assert_eq!(
            completed.status,
            enums::AttemptStatus::AuthenticationPending
        );
        assert!(completed.response.is_ok());
    }

    #[test]
    fn blank_creq_fails_the_attempt() {
        for creq in ["", " ", " \t\n "] {
            assert_eq!(
                challenge_outcome(json!({
                    "external_resource_url": CHALLENGE_URL,
                    "creq": creq
                })),
                UNUSABLE_CHALLENGE,
                "{creq:?}"
            );
        }
        // A creq that is merely padded is still sent as given.
        assert_eq!(
            challenge_outcome(json!({"external_resource_url": CHALLENGE_URL, "creq": " abc "})),
            format!("AuthenticationPending RENDERED action={CHALLENGE_URL}")
        );
    }

    #[test]
    fn an_unusable_challenge_says_which_part_was_unusable() {
        // The message is stored with the failed attempt and outlives the router's logs, so
        // it is how a production failure gets diagnosed. It names the part and echoes none
        // of the values Mercado Pago sent.
        fn message(three_ds_info: serde_json::Value) -> String {
            handle_challenge(three_ds_info)
                .expect("the challenge is handled")
                .response
                .expect_err("an unusable challenge fails the attempt")
                .message
        }
        let creq = "eyJjcmVxIjoxfQ";
        // The lenient parse drops a three_ds_info with a field of the wrong type whole, so
        // the message cannot tell an absent one from one in an unexpected shape.
        for three_ds_info in [
            serde_json::Value::Null,
            json!("x"),
            json!(5),
            json!({"external_resource_url": CHALLENGE_URL, "creq": 7}),
            json!({"external_resource_url": 5, "creq": creq}),
        ] {
            assert_eq!(
                message(three_ds_info.clone()),
                "Mercado Pago returned an unusable 3DS challenge: three_ds_info missing or in an unexpected shape",
                "{three_ds_info}"
            );
        }
        for three_ds_info in [
            // serde reads a struct from a sequence too: `[]` is a three_ds_info with no fields.
            json!([]),
            json!({"creq": creq}),
            json!({"external_resource_url": "http://acs.example.com/x", "creq": creq}),
            json!({"external_resource_url": "https://user:pw@acs.example.com/x", "creq": creq}),
            json!({"external_resource_url": "https://127.0.0.1/x", "creq": creq}),
        ] {
            assert_eq!(
                message(three_ds_info.clone()),
                "Mercado Pago returned an unusable 3DS challenge: external_resource_url is not an https URL on a domain without credentials",
                "{three_ds_info}"
            );
        }
        for three_ds_info in [
            json!({"external_resource_url": CHALLENGE_URL}),
            json!({"external_resource_url": CHALLENGE_URL, "creq": null}),
            json!({"external_resource_url": CHALLENGE_URL, "creq": " "}),
        ] {
            assert_eq!(
                message(three_ds_info.clone()),
                "Mercado Pago returned an unusable 3DS challenge: no creq",
                "{three_ds_info}"
            );
        }
        let leaked = message(json!({
            "external_resource_url": "http://user:hunter2@acs.example.com/4111111111111111",
            "creq": creq
        }));
        for value in ["hunter2", "4111111111111111", "acs.example.com", creq] {
            assert!(!leaked.contains(value), "{value} leaked into {leaked:?}");
        }
    }
}
