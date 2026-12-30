//! Transbank Webpay Plus (REST API v1.2), Chile.
//!
//! Flow: `POST /transactions` creates the transaction and returns a token and the URL of
//! Transbank's hosted page; the buyer is sent there by a form POST carrying `token_ws`, pays,
//! and comes back to `return_url` (Hyperswitch's complete-authorize URL). Only a return that
//! carries `token_ws` alone is confirmed with `PUT /transactions/{token}` (the commit); every
//! other return (buyer abort, timeout, payment form error) is never committed: the transaction
//! is read, and the payment ends failed if it is not paid. `GET /transactions/{token}` is the
//! status, `POST /transactions/{token}/refunds` reverses or nullifies. Webpay has no webhooks.

use std::collections::HashMap;

use common_enums::enums;
use common_utils::{
    errors::CustomResult,
    request::Method,
    types::{MinorUnit, StringMajorUnit, StringMajorUnitForConnector},
};
use error_stack::{report, ResultExt};
use hyperswitch_domain_models::{
    payment_method_data::{CardRedirectData, PaymentMethodData},
    router_data::{
        ConnectorAuthType, ConnectorReportedActivity, ConnectorReportedRefund,
        ConnectorResponseData, ErrorResponse, RouterData,
    },
    router_flow_types::{
        payments::{Authorize, CompleteAuthorize, PSync},
        refunds::Execute,
    },
    router_request_types::{
        CompleteAuthorizeData, CompleteAuthorizeRedirectResponse, PaymentsAuthorizeData,
        PaymentsSyncData, ResponseId,
    },
    router_response_types::{PaymentsResponseData, RedirectForm, RefundsResponseData},
    types::{PaymentsAuthorizeRouterData, PaymentsCompleteAuthorizeRouterData, RefundsRouterData},
};
use hyperswitch_interfaces::errors;
use hyperswitch_masking::{PeekInterface, Secret};
use serde::{Deserialize, Serialize};

use crate::{
    types::{RefundsResponseRouterData, ResponseRouterData},
    utils::{
        convert_back_amount_to_minor_units, get_unimplemented_payment_method_error_message,
        keep_stored_metadata,
    },
};

const WEBPAY_CONNECTOR_NAME: &str = "Webpay";

/// Path of every Webpay Plus transaction endpoint, relative to the host.
pub const TRANSACTIONS_PATH: &str = "/rswebpaytransaction/api/webpay/v1.2/transactions";

/// Header carrying the commerce code.
pub const API_KEY_ID_HEADER: &str = "Tbk-Api-Key-Id";
/// Header carrying the API key secret.
pub const API_KEY_SECRET_HEADER: &str = "Tbk-Api-Key-Secret";

/// Transbank limits (Webpay Plus REST reference).
const BUY_ORDER_MAX_LENGTH: usize = 26;
const SESSION_ID_MAX_LENGTH: usize = 61;
const RETURN_URL_MAX_LENGTH: usize = 256;
/// Characters Transbank accepts in `buy_order`, besides ASCII letters and digits.
const BUY_ORDER_SYMBOLS: &str = "|_=&%.,~:/?[+!@()>-";

/// Prefix of a `buy_order` derived from a hash of the attempt id (attempt ids that do not fit).
const HASHED_BUY_ORDER_PREFIX: &str = "HS";
const HASHED_BUY_ORDER_DIGITS: usize = 24;

/// Form field that carries the token to Transbank's page and back.
pub const TOKEN_WS: &str = "token_ws";
const TBK_TOKEN: &str = "TBK_TOKEN";
const TBK_ORDEN_COMPRA: &str = "TBK_ORDEN_COMPRA";
const TBK_ID_SESION: &str = "TBK_ID_SESION";

/// Error codes stored on an attempt that ended at the return URL without a commit.
pub const ABORTED_ERROR_CODE: &str = "TBK_ABORTED";
pub const TIMEOUT_ERROR_CODE: &str = "TBK_TIMEOUT";
pub const FORM_ERROR_CODE: &str = "TBK_FORM_ERROR";
const ABORTED_ERROR_MESSAGE: &str = "The buyer cancelled the payment on the Webpay page";
const TIMEOUT_ERROR_MESSAGE: &str =
    "The buyer did not finish the payment on the Webpay page in time";
const FORM_ERROR_MESSAGE: &str =
    "Webpay could not process the payment form and sent the buyer back to the store";

const APPROVED_RESPONSE_CODE: i64 = 0;

/// `connector_refund_id` prefixes of the refunds a payment sync reports (see
/// `reported_activity`). The ids are built on the `buy_order` (at most 26 characters), not on
/// the 64-character token: Hyperswitch stores such a refund as `ref_webpay_<id>` in the
/// `refund_id` column, which is `VARCHAR(64)`, so the id must stay within 53 characters.
const REVERSED_REFUND_ID_PREFIX: &str = "reversed_";
const NULLIFIED_REFUND_ID_PREFIX: &str = "nullified_";

pub struct WebpayRouterData<T> {
    pub amount: StringMajorUnit,
    pub router_data: T,
}

impl<T> From<(StringMajorUnit, T)> for WebpayRouterData<T> {
    fn from((amount, router_data): (StringMajorUnit, T)) -> Self {
        Self {
            amount,
            router_data,
        }
    }
}

// ============================================================================
// Auth and environment
// ============================================================================

/// `BodyKey { api_key, key1 }`: `api_key` is the API key secret (`Tbk-Api-Key-Secret`) and
/// `key1` the commerce code (`Tbk-Api-Key-Id`).
pub struct WebpayAuthType {
    pub commerce_code: Secret<String>,
    pub api_key_secret: Secret<String>,
}

impl TryFrom<&ConnectorAuthType> for WebpayAuthType {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(auth_type: &ConnectorAuthType) -> Result<Self, Self::Error> {
        match auth_type {
            ConnectorAuthType::BodyKey { api_key, key1 }
                if !api_key.peek().trim().is_empty() && !key1.peek().trim().is_empty() =>
            {
                Ok(Self {
                    commerce_code: Secret::new(key1.peek().trim().to_string()),
                    api_key_secret: Secret::new(api_key.peek().trim().to_string()),
                })
            }
            _ => Err(errors::ConnectorError::FailedToObtainAuthType.into()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebpayEnvironment {
    Production,
    Integration,
}

impl WebpayEnvironment {
    /// Integration only when the MCA is explicitly in test mode: an unset flag is production,
    /// so a live account is never sent to the integration host.
    pub fn from_test_mode(test_mode: Option<bool>) -> Self {
        if test_mode == Some(true) {
            Self::Integration
        } else {
            Self::Production
        }
    }
}

// ============================================================================
// Account configuration (MCA metadata)
// ============================================================================

/// MCA metadata key: the store (child) commerce code of a Webpay Plus Mall account. The
/// account's commerce code (`BodyKey.key1`) is then the mall (parent) code, the one Transbank
/// authenticates in the headers. Without it the account is a plain Webpay Plus commerce.
pub const MALL_CHILD_COMMERCE_CODE_KEY: &str = "mall_child_commerce_code";
/// MCA metadata key: the currency the commerce code charges, `CLP` (default) or `USD`.
pub const COMMERCE_CURRENCY_KEY: &str = "commerce_currency";
/// Attempt metadata key: the store buy order of a Mall payment, kept with the store code so
/// refunds and syncs never depend on the account metadata as it is later.
pub const MALL_CHILD_BUY_ORDER_KEY: &str = "mall_child_buy_order";

/// What the merchant connector account declares in its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebpayAccountConfig {
    /// Webpay Plus Mall: the store (child) commerce code.
    pub mall_child_commerce_code: Option<String>,
    /// The currency the commerce code charges. Transbank's create has no currency field, so
    /// a payment in any other currency would be charged as this one.
    pub commerce_currency: enums::Currency,
}

fn metadata_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    config: &'static str,
) -> CustomResult<Option<String>, errors::ConnectorError> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => {
            let value = value.trim();
            Ok((!value.is_empty()).then(|| value.to_string()))
        }
        Some(_) => Err(errors::ConnectorError::InvalidConnectorConfig { config }.into()),
    }
}

impl TryFrom<&Option<common_utils::pii::SecretSerdeValue>> for WebpayAccountConfig {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        metadata: &Option<common_utils::pii::SecretSerdeValue>,
    ) -> Result<Self, Self::Error> {
        const CHILD_CONFIG: &str =
            "mall_child_commerce_code (the store commerce code, digits only)";
        const CURRENCY_CONFIG: &str = "commerce_currency (CLP or USD)";
        let empty = serde_json::Map::new();
        let object = match metadata.as_ref().map(|metadata| metadata.peek()) {
            None | Some(serde_json::Value::Null) => &empty,
            Some(serde_json::Value::Object(object)) => object,
            Some(_) => {
                return Err(errors::ConnectorError::InvalidConnectorConfig {
                    config: "metadata (an object)",
                }
                .into())
            }
        };
        let mall_child_commerce_code =
            metadata_string(object, MALL_CHILD_COMMERCE_CODE_KEY, CHILD_CONFIG)?;
        if mall_child_commerce_code
            .as_deref()
            .is_some_and(|code| !code.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(errors::ConnectorError::InvalidConnectorConfig {
                config: CHILD_CONFIG,
            }
            .into());
        }
        let commerce_currency =
            match metadata_string(object, COMMERCE_CURRENCY_KEY, CURRENCY_CONFIG)?
                .map(|currency| currency.to_ascii_uppercase())
                .as_deref()
            {
                None | Some("CLP") => enums::Currency::CLP,
                Some("USD") => enums::Currency::USD,
                Some(_) => {
                    return Err(errors::ConnectorError::InvalidConnectorConfig {
                        config: CURRENCY_CONFIG,
                    }
                    .into())
                }
            };
        Ok(Self {
            mall_child_commerce_code,
            commerce_currency,
        })
    }
}

/// The store buy order of a Mall payment: `c` + the last 25 characters of the mall buy order
/// (Transbank's limit is 26), so it stays readable and unique per attempt. When that would be
/// the mall buy order itself (a 26-character one starting with `c`), a hash-based one instead.
pub fn mall_child_buy_order(parent: &str) -> String {
    let skip = parent
        .chars()
        .count()
        .saturating_sub(BUY_ORDER_MAX_LENGTH - 1);
    let candidate: String = std::iter::once('c')
        .chain(parent.chars().skip(skip))
        .collect();
    if candidate != parent && is_valid_buy_order(&candidate) {
        candidate
    } else {
        // `#` is not a buy order character, so this always takes the hashed form.
        buy_order_from_attempt_id(&format!("{parent}#mall-store"))
    }
}

/// The store code and buy order a Mall payment stored on its attempt, if it is one.
fn stored_mall_store(stored: Option<&serde_json::Value>) -> Option<(String, String)> {
    let object = stored?.as_object()?;
    let text = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    Some((
        text(MALL_CHILD_COMMERCE_CODE_KEY)?,
        text(MALL_CHILD_BUY_ORDER_KEY)?,
    ))
}

// ============================================================================
// Identifiers
// ============================================================================

fn is_buy_order_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || BUY_ORDER_SYMBOLS.contains(c)
}

/// Whether Transbank accepts `value` as a `buy_order` (1 to 26 allowed characters).
pub fn is_valid_buy_order(value: &str) -> bool {
    !value.is_empty() && value.len() <= BUY_ORDER_MAX_LENGTH && value.chars().all(is_buy_order_char)
}

/// The `buy_order` sent to Transbank for an attempt. The attempt id is used as is when it
/// already fits (Hyperswitch's own ids, `pay_` + 20 characters + `_1`, are 26 characters), so
/// it can be found in Transbank's portal by the attempt id. Longer ids (merchant-supplied
/// payment ids, attempt numbers from 10 on) or ids with characters Transbank refuses get
/// `HS` + 24 base-36 characters of their SHA-256, which is deterministic and keeps each attempt
/// on its own `buy_order`.
pub fn buy_order_from_attempt_id(attempt_id: &str) -> String {
    if is_valid_buy_order(attempt_id) {
        return attempt_id.to_string();
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, attempt_id.as_bytes());
    let mut value = digest
        .as_ref()
        .iter()
        .take(16)
        .fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte));
    let mut digits = Vec::with_capacity(HASHED_BUY_ORDER_DIGITS);
    for _ in 0..HASHED_BUY_ORDER_DIGITS {
        let digit = u32::try_from(value % 36)
            .ok()
            .and_then(|digit| char::from_digit(digit, 36))
            .unwrap_or('0');
        digits.push(digit.to_ascii_uppercase());
        value /= 36;
    }
    let hashed: String = digits.iter().rev().collect();
    format!("{HASHED_BUY_ORDER_PREFIX}{hashed}")
}

/// The `session_id` sent to Transbank: the payment id (at most 61 characters), so a
/// transaction seen in Transbank's portal, or a timeout return that only carries
/// `TBK_ID_SESION`, leads back to the payment. Transbank does not require it to be unique.
pub fn session_id_from_payment_id(payment_id: &str) -> String {
    payment_id.chars().take(SESSION_ID_MAX_LENGTH).collect()
}

/// A major-unit amount as the JSON number Transbank expects: CLP (zero-decimal) is an integer
/// (`1000`, never `1000.0`, which Transbank rejects for a CLP commerce), USD keeps its cents
/// (`10.5`).
fn to_webpay_amount(
    amount: &StringMajorUnit,
) -> CustomResult<serde_json::Number, errors::ConnectorError> {
    serde_json::from_str::<serde_json::Number>(&amount.get_amount_as_string())
        .change_context(errors::ConnectorError::RequestEncodingFailed)
        .attach_printable("amount is not a valid number")
}

fn validate_currency(currency: enums::Currency) -> CustomResult<(), errors::ConnectorError> {
    if matches!(currency, enums::Currency::CLP | enums::Currency::USD) {
        Ok(())
    } else {
        Err(errors::ConnectorError::CurrencyNotSupported {
            message: currency.to_string(),
            connector: WEBPAY_CONNECTOR_NAME,
        }
        .into())
    }
}

/// The payment's currency must be the one the commerce code charges.
fn validate_account_currency(
    currency: enums::Currency,
    account: &WebpayAccountConfig,
) -> CustomResult<(), errors::ConnectorError> {
    if currency == account.commerce_currency {
        Ok(())
    } else {
        Err(errors::ConnectorError::CurrencyNotSupported {
            message: format!(
                "{currency} (this Webpay commerce code charges {}; a USD payment needs a USD \
                 commerce code from Transbank and commerce_currency USD on the account)",
                account.commerce_currency
            ),
            connector: WEBPAY_CONNECTOR_NAME,
        }
        .into())
    }
}

fn validate_capture_method(
    capture_method: Option<enums::CaptureMethod>,
) -> CustomResult<(), errors::ConnectorError> {
    if matches!(
        capture_method,
        None | Some(enums::CaptureMethod::Automatic | enums::CaptureMethod::SequentialAutomatic)
    ) {
        Ok(())
    } else {
        Err(errors::ConnectorError::NotSupported {
            message: "manual capture".to_string(),
            connector: WEBPAY_CONNECTOR_NAME.into(),
        }
        .into())
    }
}

// ============================================================================
// Authorize: create the transaction
// ============================================================================

/// A plain commerce sends `amount`; a Mall one sends no `amount` and one `details` entry
/// with the store (the order of the fields is the one Transbank documents).
#[derive(Debug, Serialize, PartialEq)]
pub struct WebpayCreateRequest {
    pub buy_order: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<serde_json::Number>,
    pub return_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<WebpayMallDetailRequest>>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct WebpayMallDetailRequest {
    pub amount: serde_json::Number,
    pub commerce_code: String,
    pub buy_order: String,
}

impl TryFrom<&WebpayRouterData<&PaymentsAuthorizeRouterData>> for WebpayCreateRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: &WebpayRouterData<&PaymentsAuthorizeRouterData>,
    ) -> Result<Self, Self::Error> {
        let router_data = item.router_data;
        match &router_data.request.payment_method_data {
            PaymentMethodData::CardRedirect(CardRedirectData::CardRedirect {}) => {}
            _ => {
                return Err(errors::ConnectorError::NotImplemented(
                    get_unimplemented_payment_method_error_message("webpay"),
                )
                .into())
            }
        }
        validate_currency(router_data.request.currency)?;
        let account = WebpayAccountConfig::try_from(&router_data.connector_meta_data)?;
        validate_account_currency(router_data.request.currency, &account)?;
        validate_capture_method(router_data.request.capture_method)?;

        let buy_order = router_data.connector_request_reference_id.clone();
        if !is_valid_buy_order(&buy_order) {
            return Err(report!(errors::ConnectorError::InvalidDataFormat {
                field_name: "buy_order".into(),
            }))
            .attach_printable(
                "the connector request reference id is not a valid Webpay buy_order",
            );
        }

        let return_url = router_data
            .request
            .complete_authorize_url
            .as_ref()
            .map(|url| url.peek().clone())
            .ok_or(errors::ConnectorError::MissingRequiredField {
                field_name: "complete_authorize_url".into(),
            })?;
        if return_url.len() > RETURN_URL_MAX_LENGTH {
            return Err(report!(errors::ConnectorError::InvalidDataFormat {
                field_name: "complete_authorize_url".into(),
            }))
            .attach_printable("Webpay accepts a return_url of at most 256 characters");
        }

        let amount = to_webpay_amount(&item.amount)?;
        let (amount, details) = match account.mall_child_commerce_code {
            Some(commerce_code) => (
                None,
                Some(vec![WebpayMallDetailRequest {
                    amount,
                    commerce_code,
                    buy_order: mall_child_buy_order(&buy_order),
                }]),
            ),
            None => (Some(amount), None),
        };
        Ok(Self {
            session_id: session_id_from_payment_id(&router_data.payment_id),
            buy_order,
            amount,
            return_url,
            details,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayCreateResponse {
    pub token: String,
    pub url: String,
}

impl
    TryFrom<
        ResponseRouterData<
            Authorize,
            WebpayCreateResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    > for RouterData<Authorize, PaymentsAuthorizeData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<
            Authorize,
            WebpayCreateResponse,
            PaymentsAuthorizeData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let WebpayCreateResponse { token, url } = item.response;
        if token.trim().is_empty() || url.trim().is_empty() {
            return Err(report!(errors::ConnectorError::ResponseHandlingFailed))
                .attach_printable("Webpay created a transaction without token or url");
        }
        // Transbank's page expects a form POST with the token in `token_ws`; the token lives
        // 5 minutes.
        let redirect_form = RedirectForm::Form {
            endpoint: Secret::new(url),
            method: Method::Post,
            form_fields: HashMap::from([(TOKEN_WS.to_string(), Secret::new(token.clone()))]),
        };
        let buy_order = item.data.connector_request_reference_id.clone();
        // A Mall payment keeps its store code and buy order on the attempt, for its refunds.
        let connector_metadata = WebpayAccountConfig::try_from(&item.data.connector_meta_data)?
            .mall_child_commerce_code
            .map(|commerce_code| {
                serde_json::json!({
                    MALL_CHILD_COMMERCE_CODE_KEY: commerce_code,
                    MALL_CHILD_BUY_ORDER_KEY: mall_child_buy_order(&buy_order),
                })
            });
        Ok(Self {
            status: enums::AttemptStatus::AuthenticationPending,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(token),
                redirection_data: Box::new(Some(redirect_form)),
                mandate_reference: Box::new(None),
                connector_metadata,
                network_txn_id: None,
                connector_response_reference_id: Some(buy_order),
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

// ============================================================================
// Return to the store
// ============================================================================

/// What the buyer brought back to the return URL (Transbank's documented cases; the
/// parameters arrive in the query string or in a form body depending on the case).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebpayReturn {
    /// Only `token_ws`: the buyer finished on Webpay (approved or rejected); the commit
    /// decides.
    Commit { token: String },
    /// `TBK_TOKEN` without `token_ws`: the buyer cancelled on Webpay's page.
    Aborted { token: String },
    /// Only `TBK_ORDEN_COMPRA` / `TBK_ID_SESION`: the buyer ran out of time on Webpay's page.
    TimedOut { buy_order: Option<String> },
    /// `token_ws` and `TBK_TOKEN`: the payment form failed and the buyer chose to go back.
    FormError { token: String },
    /// None of Transbank's parameters.
    Unknown,
}

#[derive(Default)]
struct ReturnFields {
    token_ws: Option<String>,
    tbk_token: Option<String>,
    tbk_orden_compra: Option<String>,
    tbk_id_sesion: Option<String>,
}

impl ReturnFields {
    fn set(&mut self, key: &str, value: &str) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        let slot = if key.eq_ignore_ascii_case(TOKEN_WS) {
            &mut self.token_ws
        } else if key.eq_ignore_ascii_case(TBK_TOKEN) {
            &mut self.tbk_token
        } else if key.eq_ignore_ascii_case(TBK_ORDEN_COMPRA) {
            &mut self.tbk_orden_compra
        } else if key.eq_ignore_ascii_case(TBK_ID_SESION) {
            &mut self.tbk_id_sesion
        } else {
            return;
        };
        if slot.is_none() {
            *slot = Some(value.to_string());
        }
    }
}

/// Classifies a return from its query string and its (form or JSON) body; Transbank may use
/// either, so both are read.
pub fn classify_return(query: Option<&str>, payload: Option<&serde_json::Value>) -> WebpayReturn {
    let mut fields = ReturnFields::default();
    if let Some(query) = query {
        for (key, value) in url::form_urlencoded::parse(query.trim_start_matches('?').as_bytes()) {
            fields.set(&key, &value);
        }
    }
    if let Some(object) = payload.and_then(|payload| payload.as_object()) {
        for (key, value) in object {
            if let Some(value) = value.as_str() {
                fields.set(key, value);
            }
        }
    }
    match (fields.token_ws, fields.tbk_token) {
        (Some(_), Some(token)) => WebpayReturn::FormError { token },
        (Some(token), None) => WebpayReturn::Commit { token },
        (None, Some(token)) => WebpayReturn::Aborted { token },
        (None, None) if fields.tbk_orden_compra.is_some() || fields.tbk_id_sesion.is_some() => {
            WebpayReturn::TimedOut {
                buy_order: fields.tbk_orden_compra,
            }
        }
        (None, None) => WebpayReturn::Unknown,
    }
}

pub fn classify_redirect_response(
    redirect_response: Option<&CompleteAuthorizeRedirectResponse>,
) -> WebpayReturn {
    let query = redirect_response
        .and_then(|response| response.params.as_ref())
        .map(|params| params.peek().as_str());
    let payload = redirect_response
        .and_then(|response| response.payload.as_ref())
        .map(|payload| payload.peek());
    classify_return(query, payload)
}

/// Whether a commit error says the buyer aborted ("Invalid finished state: aborted"), the one
/// commit error that is final: any other leaves the result unknown.
pub fn is_aborted_commit(error: &ErrorResponse) -> bool {
    error.status_code == 422
        && error
            .message
            .to_lowercase()
            .contains("finished state: aborted")
}

/// The call CompleteAuthorize makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebpayCompleteAction {
    /// `PUT /transactions/{token}`.
    Commit { token: String },
    /// `GET /transactions/{token}`: the return did not carry `token_ws` alone, so the
    /// transaction is only read, never committed.
    StatusCheck {
        token: String,
        unpaid: Option<UnpaidReturn>,
    },
}

/// A return Webpay documents as not paid: the code and message the attempt ends with when the
/// transaction is read and is not paid.
pub type UnpaidReturn = (&'static str, &'static str);

impl WebpayCompleteAction {
    pub fn token(&self) -> &str {
        match self {
            Self::Commit { token } | Self::StatusCheck { token, .. } => token,
        }
    }
}

/// Decides the CompleteAuthorize call. The token to commit is the one created for this
/// attempt; a `token_ws` that is not that token is refused, so a return can never commit
/// another transaction. A `Pending` attempt (a commit or a read of unknown result) is committed
/// again: Transbank's commit is idempotent, and an error leaves it pending. The returns Webpay
/// documents as not paid are read (another return may have paid the transaction), and end the
/// attempt only when they name this transaction. A payment closed in Hyperswitch is refused:
/// the buyer may still pay on Transbank's page, and an uncommitted transaction is not charged.
pub fn complete_authorize_action(
    router_data: &PaymentsCompleteAuthorizeRouterData,
) -> CustomResult<WebpayCompleteAction, errors::ConnectorError> {
    let stored_token = router_data
        .request
        .connector_transaction_id
        .clone()
        .filter(|token| !token.is_empty())
        .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?;
    if is_closed(router_data.status) {
        return Err(report!(errors::ConnectorError::FlowNotSupported {
            flow: "Payment of a cancelled or expired payment".to_string(),
            connector: WEBPAY_CONNECTOR_NAME.to_string(),
        }));
    }
    let unpaid = match classify_redirect_response(router_data.request.redirect_response.as_ref()) {
        WebpayReturn::Commit { token } if token != stored_token => {
            return Err(report!(errors::ConnectorError::InvalidDataFormat {
                field_name: TOKEN_WS.into(),
            }))
            .attach_printable("token_ws is not the Webpay transaction created for this attempt")
        }
        WebpayReturn::Commit { .. } => {
            return Ok(WebpayCompleteAction::Commit {
                token: stored_token,
            })
        }
        WebpayReturn::Aborted { token } if token == stored_token => {
            Some((ABORTED_ERROR_CODE, ABORTED_ERROR_MESSAGE))
        }
        WebpayReturn::FormError { token } if token == stored_token => {
            Some((FORM_ERROR_CODE, FORM_ERROR_MESSAGE))
        }
        WebpayReturn::TimedOut { buy_order }
            if buy_order.as_ref() == Some(&router_data.connector_request_reference_id) =>
        {
            Some((TIMEOUT_ERROR_CODE, TIMEOUT_ERROR_MESSAGE))
        }
        WebpayReturn::Aborted { .. }
        | WebpayReturn::FormError { .. }
        | WebpayReturn::TimedOut { .. }
        | WebpayReturn::Unknown => None,
    };
    Ok(WebpayCompleteAction::StatusCheck {
        token: stored_token,
        unpaid,
    })
}

// ============================================================================
// Commit / status response
// ============================================================================

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WebpayTransactionStatus {
    Initialized,
    Authorized,
    Reversed,
    Failed,
    Nullified,
    PartiallyNullified,
    Captured,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayCardDetail {
    /// Last four digits.
    pub card_number: Option<String>,
}

/// Body of both the commit and the status. A Mall transaction carries the outcome in
/// `details` (one entry per store; this connector creates one) instead of at the top level.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct WebpayTransactionResponse {
    pub vci: Option<String>,
    pub amount: Option<serde_json::Number>,
    #[serde(default)]
    pub status: Option<WebpayTransactionStatus>,
    pub buy_order: Option<String>,
    pub session_id: Option<String>,
    pub card_detail: Option<WebpayCardDetail>,
    pub accounting_date: Option<String>,
    pub transaction_date: Option<String>,
    pub authorization_code: Option<String>,
    pub payment_type_code: Option<String>,
    pub response_code: Option<i64>,
    pub installments_amount: Option<serde_json::Number>,
    pub installments_number: Option<i64>,
    pub balance: Option<serde_json::Number>,
    pub details: Option<Vec<WebpayTransactionDetail>>,
}

/// One store of a Mall transaction.
#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayTransactionDetail {
    pub amount: Option<serde_json::Number>,
    #[serde(default)]
    pub status: Option<WebpayTransactionStatus>,
    pub authorization_code: Option<String>,
    pub payment_type_code: Option<String>,
    pub response_code: Option<i64>,
    pub installments_amount: Option<serde_json::Number>,
    pub installments_number: Option<i64>,
    pub commerce_code: Option<String>,
    pub buy_order: Option<String>,
    pub balance: Option<serde_json::Number>,
}

/// The outcome of a transaction body, wherever it lives: the top level of a plain commerce,
/// the (single) store detail of a Mall one.
#[derive(Debug)]
pub struct WebpayTransaction {
    pub status: WebpayTransactionStatus,
    pub response_code: Option<i64>,
    pub amount: Option<serde_json::Number>,
    pub balance: Option<serde_json::Number>,
    pub authorization_code: Option<String>,
    pub payment_type_code: Option<String>,
    pub installments_number: Option<i64>,
    /// The body carries the buyer's card: Transbank shows it from the moment the buyer pays,
    /// before any commit.
    pub buyer_paid: bool,
    /// The mall buy order (the top level), as the reference of the attempt.
    pub buy_order: Option<String>,
    /// Mall only: the store code and buy order Transbank reports.
    pub mall_store: Option<(String, String)>,
}

impl WebpayTransactionResponse {
    pub fn transaction(&self) -> WebpayTransaction {
        let buyer_paid = self.vci.is_some() || self.card_detail.is_some();
        match self.details.as_ref().and_then(|details| details.first()) {
            Some(detail) => WebpayTransaction {
                status: detail.status.unwrap_or(WebpayTransactionStatus::Unknown),
                response_code: detail.response_code,
                amount: detail.amount.clone(),
                balance: detail.balance.clone(),
                authorization_code: detail.authorization_code.clone(),
                payment_type_code: detail.payment_type_code.clone(),
                installments_number: detail.installments_number,
                buyer_paid,
                buy_order: self.buy_order.clone(),
                mall_store: detail.commerce_code.clone().zip(detail.buy_order.clone()),
            },
            None => WebpayTransaction {
                status: self.status.unwrap_or(WebpayTransactionStatus::Unknown),
                response_code: self.response_code,
                amount: self.amount.clone(),
                balance: self.balance.clone(),
                authorization_code: self.authorization_code.clone(),
                payment_type_code: self.payment_type_code.clone(),
                installments_number: self.installments_number,
                buyer_paid,
                buy_order: self.buy_order.clone(),
                mall_store: None,
            },
        }
    }
}

/// Where a transaction body came from: a commit made now, or a read (status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebpayResponseSource {
    Commit,
    Status,
}

/// A readable message for a Webpay Plus authorization response code.
pub fn response_code_message(response_code: i64) -> String {
    match response_code {
        -1 => "Rejected: possible error in the transaction data".to_string(),
        -2 => "Rejected: the transaction failed because of the card or its account".to_string(),
        -3 => "Rejected: transaction error".to_string(),
        -4 => "Rejected by the card issuer".to_string(),
        -5 => "Rejected: possible fraud risk".to_string(),
        code => format!("Webpay rejected the transaction (response code {code})"),
    }
}

struct TransactionOutcome {
    status: enums::AttemptStatus,
    /// `(code, message)` when the attempt failed.
    error: Option<(String, String)>,
}

impl TransactionOutcome {
    fn status(status: enums::AttemptStatus) -> Self {
        Self {
            status,
            error: None,
        }
    }

    fn failure(response: &WebpayTransaction) -> Self {
        let (code, message) = match response.response_code {
            Some(code) if code != APPROVED_RESPONSE_CODE => {
                (code.to_string(), response_code_message(code))
            }
            _ => {
                let status = serde_json::to_value(response.status)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_string))
                    .unwrap_or_else(|| "UNKNOWN".to_string());
                (
                    status.clone(),
                    format!("The Webpay transaction is {status}"),
                )
            }
        };
        Self {
            status: enums::AttemptStatus::Failure,
            error: Some((code, message)),
        }
    }
}

/// The body says neither that the buyer was charged nor that the charge was rejected: no
/// (recognizable) status and no rejection code, or a status that holds money without its code.
fn has_no_outcome(response: &WebpayTransaction) -> bool {
    match response.status {
        WebpayTransactionStatus::Unknown => response
            .response_code
            .is_none_or(|code| code == APPROVED_RESPONSE_CODE),
        WebpayTransactionStatus::Authorized
        | WebpayTransactionStatus::Captured
        | WebpayTransactionStatus::PartiallyNullified => response.response_code.is_none(),
        WebpayTransactionStatus::Initialized
        | WebpayTransactionStatus::Reversed
        | WebpayTransactionStatus::Failed
        | WebpayTransactionStatus::Nullified => false,
    }
}

/// A commit answer that does not settle the payment: no outcome, or a status Transbank does not
/// document for a commit and that does not say the money was refused or given back.
fn commit_is_unsettled(response: &WebpayTransaction) -> bool {
    has_no_outcome(response)
        || (matches!(
            response.status,
            WebpayTransactionStatus::Initialized
                | WebpayTransactionStatus::Captured
                | WebpayTransactionStatus::PartiallyNullified
        ) && response
            .response_code
            .is_none_or(|code| code == APPROVED_RESPONSE_CODE))
}

/// Payments Hyperswitch closed without a charge: a buyer who comes back must not be charged.
fn is_closed(status: enums::AttemptStatus) -> bool {
    matches!(
        status,
        enums::AttemptStatus::Voided
            | enums::AttemptStatus::VoidedPostCharge
            | enums::AttemptStatus::VoidInitiated
            | enums::AttemptStatus::Expired
    )
}

/// Whether a status read denies a charge Hyperswitch holds: anything but an approved
/// authorization, its capture, or one of its refunds.
fn contradicts_charge(response: &WebpayTransaction) -> bool {
    match response.status {
        WebpayTransactionStatus::Authorized | WebpayTransactionStatus::Captured => {
            response.response_code != Some(APPROVED_RESPONSE_CODE)
        }
        WebpayTransactionStatus::Reversed
        | WebpayTransactionStatus::Nullified
        | WebpayTransactionStatus::PartiallyNullified => false,
        WebpayTransactionStatus::Initialized
        | WebpayTransactionStatus::Failed
        | WebpayTransactionStatus::Unknown => true,
    }
}

fn is_charged(status: enums::AttemptStatus) -> bool {
    matches!(
        status,
        enums::AttemptStatus::Charged | enums::AttemptStatus::PartialCharged
    )
}

/// The attempt status a transaction body means.
///
/// A commit is approved only when `response_code` is 0 and `status` is `AUTHORIZED`; any other
/// outcome fails, and an answer that does not settle it (see `commit_is_unsettled`) leaves the
/// attempt pending for a status read to resolve: Transbank may have charged, and a failed attempt
/// is never read again. A status read also knows the attempt status: a payment Hyperswitch already
/// charged stays charged whatever Transbank reports (a reversal or nullification is one of its
/// refunds, which Hyperswitch tracks on their own).
fn transaction_outcome(
    response: &WebpayTransaction,
    source: WebpayResponseSource,
    current_status: enums::AttemptStatus,
) -> TransactionOutcome {
    let approved = response.response_code == Some(APPROVED_RESPONSE_CODE);
    match (source, response.status) {
        (WebpayResponseSource::Commit, WebpayTransactionStatus::Authorized) if approved => {
            TransactionOutcome::status(enums::AttemptStatus::Charged)
        }
        (WebpayResponseSource::Commit, _) if commit_is_unsettled(response) => {
            TransactionOutcome::status(enums::AttemptStatus::Pending)
        }
        (WebpayResponseSource::Commit, _) => TransactionOutcome::failure(response),
        // A status read never downgrades a payment Hyperswitch already charged: reversals and
        // nullifications are its refunds (reported apart, see `reported_activity`), and no
        // other status takes back money already taken.
        (WebpayResponseSource::Status, _) if is_charged(current_status) => {
            TransactionOutcome::status(current_status)
        }
        (
            WebpayResponseSource::Status,
            WebpayTransactionStatus::Authorized
            | WebpayTransactionStatus::Captured
            | WebpayTransactionStatus::PartiallyNullified,
        ) if approved => TransactionOutcome::status(enums::AttemptStatus::Charged),
        // A payment closed in Hyperswitch is not reopened: a later return would commit it.
        (WebpayResponseSource::Status, _) if is_closed(current_status) => {
            TransactionOutcome::status(current_status)
        }
        (WebpayResponseSource::Status, WebpayTransactionStatus::Initialized) => {
            TransactionOutcome::status(enums::AttemptStatus::AuthenticationPending)
        }
        (WebpayResponseSource::Status, WebpayTransactionStatus::Unknown) => {
            TransactionOutcome::status(current_status)
        }
        (WebpayResponseSource::Status, _) if has_no_outcome(response) => {
            TransactionOutcome::status(current_status)
        }
        (WebpayResponseSource::Status, _) => TransactionOutcome::failure(response),
    }
}

/// The outcome of a return Webpay documents as not paid, once its transaction reads
/// `INITIALIZED`: failed if the buyer never paid, so no commit can be running at Transbank.
fn unpaid_outcome(
    (code, message): UnpaidReturn,
    response: &WebpayTransaction,
    current_status: enums::AttemptStatus,
) -> TransactionOutcome {
    if is_charged(current_status) || response.buyer_paid {
        TransactionOutcome::status(current_status)
    } else {
        TransactionOutcome {
            status: enums::AttemptStatus::Failure,
            error: Some((code.to_string(), message.to_string())),
        }
    }
}

fn transaction_router_response(
    response: &WebpayTransaction,
    source: WebpayResponseSource,
    unpaid: Option<UnpaidReturn>,
    current_status: enums::AttemptStatus,
    token: String,
    http_code: u16,
) -> (
    enums::AttemptStatus,
    Result<PaymentsResponseData, ErrorResponse>,
) {
    if source == WebpayResponseSource::Status
        && is_charged(current_status)
        && contradicts_charge(response)
    {
        router_env::logger::warn!(
            webpay_status = ?response.status,
            response_code = ?response.response_code,
            buy_order = ?response.buy_order,
            "webpay: a status read denies a payment held as charged; it stays charged"
        );
    }
    let outcome = match unpaid {
        Some(unpaid) if response.status == WebpayTransactionStatus::Initialized => {
            unpaid_outcome(unpaid, response, current_status)
        }
        _ => transaction_outcome(response, source, current_status),
    };
    let reference = response.buy_order.clone();
    match outcome.error {
        Some((code, message)) => (
            outcome.status,
            Err(ErrorResponse {
                status_code: http_code,
                code,
                message: message.clone(),
                reason: Some(message),
                attempt_status: Some(outcome.status),
                connector_transaction_id: Some(token),
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
                connector_response_reference_id: reference,
            }),
        ),
        None => {
            let connector_metadata = (outcome.status == enums::AttemptStatus::Charged).then(|| {
                // Only what the body carries: these keys go over the stored ones, and a value
                // missing from a later read must not erase it.
                let mall_store = response.mall_store.as_ref();
                let metadata: serde_json::Map<String, serde_json::Value> = [
                    (
                        "authorization_code",
                        response.authorization_code.clone().map(Into::into),
                    ),
                    (
                        "payment_type_code",
                        response.payment_type_code.clone().map(Into::into),
                    ),
                    (
                        "installments_number",
                        response.installments_number.map(Into::into),
                    ),
                    (
                        MALL_CHILD_COMMERCE_CODE_KEY,
                        mall_store.map(|(commerce_code, _)| commerce_code.clone().into()),
                    ),
                    (
                        MALL_CHILD_BUY_ORDER_KEY,
                        mall_store.map(|(_, buy_order)| buy_order.clone().into()),
                    ),
                ]
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| (key.to_string(), value)))
                .collect();
                serde_json::Value::Object(metadata)
            });
            (
                outcome.status,
                Ok(PaymentsResponseData::TransactionResponse {
                    resource_id: ResponseId::ConnectorTransactionId(token),
                    redirection_data: Box::new(None),
                    mandate_reference: Box::new(None),
                    connector_metadata,
                    network_txn_id: None,
                    connector_response_reference_id: reference,
                    incremental_authorization_allowed: None,
                    charges: None,
                    network_txn_link_id: None,
                    payment_account_reference: None,
                    authentication_data: None,
                }),
            )
        }
    }
}

impl
    TryFrom<
        ResponseRouterData<
            CompleteAuthorize,
            WebpayTransactionResponse,
            CompleteAuthorizeData,
            PaymentsResponseData,
        >,
    > for RouterData<CompleteAuthorize, CompleteAuthorizeData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<
            CompleteAuthorize,
            WebpayTransactionResponse,
            CompleteAuthorizeData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let action = complete_authorize_action(&item.data)?;
        let (source, unpaid) = match action {
            WebpayCompleteAction::Commit { .. } => (WebpayResponseSource::Commit, None),
            WebpayCompleteAction::StatusCheck { unpaid, .. } => {
                (WebpayResponseSource::Status, unpaid)
            }
        };
        let (status, response) = transaction_router_response(
            &item.response.transaction(),
            source,
            unpaid,
            item.data.status,
            action.token().to_string(),
            item.http_code,
        );
        let stored = item.data.request.connector_meta.clone();
        let mut router_data = Self {
            status,
            response,
            ..item.data
        };
        // The commit's keys over what the attempt stored (a Mall payment's store data).
        keep_stored_metadata(&mut router_data, stored.as_ref());
        Ok(router_data)
    }
}

impl
    TryFrom<
        ResponseRouterData<
            PSync,
            WebpayTransactionResponse,
            PaymentsSyncData,
            PaymentsResponseData,
        >,
    > for RouterData<PSync, PaymentsSyncData, PaymentsResponseData>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: ResponseRouterData<
            PSync,
            WebpayTransactionResponse,
            PaymentsSyncData,
            PaymentsResponseData,
        >,
    ) -> Result<Self, Self::Error> {
        let token = item
            .data
            .request
            .connector_transaction_id
            .get_connector_transaction_id()
            .change_context(errors::ConnectorError::MissingConnectorTransactionID)?;
        let transaction = item.response.transaction();
        let activity = reported_activity(
            &transaction,
            &item.data.connector_request_reference_id,
            item.data.status,
            item.data.request.amount,
            item.data.request.currency,
        );
        let (status, response) = transaction_router_response(
            &transaction,
            WebpayResponseSource::Status,
            None,
            item.data.status,
            token,
            item.http_code,
        );
        let stored = item.data.request.connector_meta.clone();
        let mut router_data = Self {
            status,
            response,
            ..item.data
        };
        keep_stored_metadata(&mut router_data, stored.as_ref());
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

/// A major-unit amount from a Transbank body in the payment's minor units, with the same
/// convertor the connector sends amounts with (CLP is zero-decimal, USD has cents).
fn to_minor_units(amount: &serde_json::Number, currency: enums::Currency) -> Option<MinorUnit> {
    let amount: StringMajorUnit =
        serde_json::from_value(serde_json::Value::String(amount.to_string())).ok()?;
    convert_back_amount_to_minor_units(&StringMajorUnitForConnector, amount, currency).ok()
}

/// How much of the payment Transbank's status says was nullified: the payment amount minus
/// the `balance` left. `None` (and nothing is reported) unless the balance is present,
/// converts, is not negative and is below the payment amount, and Transbank's own `amount`,
/// when present, is this payment's amount.
fn nullified_total(
    response: &WebpayTransaction,
    payment_amount: MinorUnit,
    currency: enums::Currency,
) -> Option<i64> {
    let payment_amount = payment_amount.get_amount_as_i64();
    let transbank_amount = response
        .amount
        .as_ref()
        .map(|amount| to_minor_units(amount, currency));
    if matches!(transbank_amount, Some(amount) if amount != Some(MinorUnit::new(payment_amount))) {
        return None;
    }
    let balance = to_minor_units(response.balance.as_ref()?, currency)?.get_amount_as_i64();
    (0..payment_amount)
        .contains(&balance)
        .then_some(payment_amount - balance)
}

/// The refunds a status read shows for a payment Hyperswitch already charged, made outside
/// Hyperswitch (on Transbank's portal) or through it; the reconciliation subtracts the ones
/// Hyperswitch already holds, so its own refunds are never recorded twice.
///
/// - `REVERSED` (the whole payment, same day): one refund standing for the remaining balance,
///   with an id per transaction (its `buy_order`).
/// - `NULLIFIED` / `PARTIALLY_NULLIFIED`: the cumulative nullified total (payment amount minus
///   `balance`), with an id per transaction and total, so a repeated sync dedupes and a later,
///   larger total is recorded as a new refund. Nothing without a consistent `balance`.
/// - Anything else, or an attempt that is not charged: nothing.
pub fn reported_activity(
    response: &WebpayTransaction,
    buy_order: &str,
    attempt_status: enums::AttemptStatus,
    payment_amount: MinorUnit,
    currency: enums::Currency,
) -> Option<ConnectorReportedActivity> {
    if !is_charged(attempt_status) {
        return None;
    }
    let refund = match response.status {
        WebpayTransactionStatus::Reversed => ConnectorReportedRefund {
            connector_refund_id: format!("{REVERSED_REFUND_ID_PREFIX}{buy_order}"),
            // Ignored for a balance refund: the reconciliation computes it.
            amount: payment_amount,
            status: enums::RefundStatus::Success,
            amount_is_remaining_balance: true,
            amount_is_cumulative_total: false,
        },
        WebpayTransactionStatus::Nullified | WebpayTransactionStatus::PartiallyNullified => {
            let Some(total) = nullified_total(response, payment_amount, currency) else {
                router_env::logger::warn!(
                    webpay_status = ?response.status,
                    balance = ?response.balance,
                    amount = ?response.amount,
                    "webpay: nullified payment without a consistent balance; the refunded \
                     amount is unknown, so it is not reported"
                );
                return None;
            };
            ConnectorReportedRefund {
                connector_refund_id: format!("{NULLIFIED_REFUND_ID_PREFIX}{buy_order}_{total}"),
                amount: MinorUnit::new(total),
                status: enums::RefundStatus::Success,
                amount_is_remaining_balance: false,
                amount_is_cumulative_total: true,
            }
        }
        WebpayTransactionStatus::Initialized
        | WebpayTransactionStatus::Authorized
        | WebpayTransactionStatus::Failed
        | WebpayTransactionStatus::Captured
        | WebpayTransactionStatus::Unknown => return None,
    };
    Some(ConnectorReportedActivity {
        refunds: vec![refund],
        dispute: None,
    })
}

// ============================================================================
// Refunds
// ============================================================================

/// A plain commerce sends the amount; a Mall payment also names its store and store buy
/// order, read from what the payment stored at authorize (never from the account metadata,
/// which may have changed since).
#[derive(Debug, Serialize, PartialEq)]
pub struct WebpayRefundRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commerce_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buy_order: Option<String>,
    pub amount: serde_json::Number,
}

impl<F> TryFrom<&WebpayRouterData<&RefundsRouterData<F>>> for WebpayRefundRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &WebpayRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        let router_data = item.router_data;
        validate_currency(router_data.request.currency)?;
        let amount = to_webpay_amount(&item.amount)?;
        match stored_mall_store(router_data.request.connector_metadata.as_ref()) {
            Some((commerce_code, buy_order)) => Ok(Self {
                commerce_code: Some(commerce_code),
                buy_order: Some(buy_order),
                amount,
            }),
            None => {
                // A Mall account's payment without its store data cannot be refunded: a plain
                // refund would be refused by Transbank anyway.
                if WebpayAccountConfig::try_from(&router_data.connector_meta_data)
                    .ok()
                    .and_then(|account| account.mall_child_commerce_code)
                    .is_some()
                {
                    return Err(report!(errors::ConnectorError::MissingRequiredField {
                        field_name: MALL_CHILD_BUY_ORDER_KEY.into(),
                    }))
                    .attach_printable(
                        "the Webpay Mall payment has no store data stored to refund it",
                    );
                }
                Ok(Self {
                    commerce_code: None,
                    buy_order: None,
                    amount,
                })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WebpayRefundType {
    /// The whole payment was reversed (same day); Transbank returns no other data.
    Reversed,
    /// A nullification (total or partial); `response_code` 0 is success.
    Nullified,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayRefundResponse {
    #[serde(rename = "type")]
    pub refund_type: WebpayRefundType,
    pub authorization_code: Option<String>,
    pub authorization_date: Option<String>,
    pub balance: Option<serde_json::Number>,
    pub nullified_amount: Option<serde_json::Number>,
    pub response_code: Option<i64>,
}

/// A readable message for the codes Transbank documents for refunds.
pub fn refund_code_message(code: i64) -> String {
    match code {
        16 => "The transaction cannot be refunded".to_string(),
        53 => "Partial refunds are not allowed for installment sales".to_string(),
        284 => "The refund period of the transaction has expired".to_string(),
        310 => "The transaction was already voided".to_string(),
        311 => "The refund amount exceeds the transaction balance".to_string(),
        code => format!("Webpay rejected the refund (response code {code})"),
    }
}

impl TryFrom<RefundsResponseRouterData<Execute, WebpayRefundResponse>>
    for RefundsRouterData<Execute>
{
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(
        item: RefundsResponseRouterData<Execute, WebpayRefundResponse>,
    ) -> Result<Self, Self::Error> {
        let refund_id = item.data.request.refund_id.clone();
        let response = match item.response.refund_type {
            WebpayRefundType::Reversed => Ok(RefundsResponseData {
                // A reversal carries no id of its own.
                connector_refund_id: refund_id,
                refund_status: enums::RefundStatus::Success,
            }),
            WebpayRefundType::Nullified => match item.response.response_code {
                // Without its code the nullification is not confirmed: left pending, like an
                // undocumented type.
                code @ (None | Some(APPROVED_RESPONSE_CODE)) => Ok(RefundsResponseData {
                    connector_refund_id: item
                        .response
                        .authorization_code
                        .clone()
                        .filter(|code| !code.is_empty())
                        .unwrap_or(refund_id),
                    refund_status: if code.is_some() {
                        enums::RefundStatus::Success
                    } else {
                        enums::RefundStatus::Pending
                    },
                }),
                Some(code) => {
                    let message = refund_code_message(code);
                    Err(ErrorResponse {
                        status_code: item.http_code,
                        code: code.to_string(),
                        message: message.clone(),
                        reason: Some(message),
                        attempt_status: None,
                        connector_transaction_id: Some(
                            item.data.request.connector_transaction_id.clone(),
                        ),
                        network_advice_code: None,
                        network_decline_code: None,
                        network_error_message: None,
                        connector_metadata: None,
                        connector_response_reference_id: None,
                    })
                }
            },
            // Never documented: left pending rather than failed, so a refund that did happen
            // is not retried on top of itself.
            WebpayRefundType::Unknown => Ok(RefundsResponseData {
                connector_refund_id: refund_id,
                refund_status: enums::RefundStatus::Pending,
            }),
        };
        Ok(Self {
            response,
            ..item.data
        })
    }
}

// ============================================================================
// Errors
// ============================================================================

/// Transbank's error body (HTTP 400, 401, 404, 422, 500): only a message, no code.
#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayErrorResponse {
    pub error_message: String,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use common_utils::types::MinorUnit;
    use hyperswitch_domain_models::{
        payment_address::PaymentAddress,
        router_request_types::{RefundsData, SyncRequestType},
        types::PaymentsSyncRouterData,
    };

    use super::*;

    const TOKEN: &str = "01ab8fd3c1e7e2b9e9f62c1a8c1c56c2cd3b1d3e8f0a9b6c4d2e1f0a9b8c7d6e";
    const OTHER_TOKEN: &str = "01ab0000000000000000000000000000000000000000000000000000000000ff";
    const PAGE_URL: &str = "https://webpay3gint.transbank.cl/webpayserver/initTransaction";
    const COMPLETE_URL: &str =
        "https://hyperswitch.example/payments/pay_wp1/merchant_1/redirect/complete/webpay";
    const ATTEMPT_ID: &str = "pay_Q3bXmkf8yH2JD6x1Ns9V_1";

    const COMMIT_APPROVED: &str = r#"{"vci":"TSY","amount":1000,"status":"AUTHORIZED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1130","transaction_date":"2026-11-30T20:50:00.000Z","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0}"#;
    const COMMIT_REJECTED: &str = r#"{"vci":"TSY","amount":1000,"status":"FAILED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"0568"},"accounting_date":"1130","transaction_date":"2026-11-30T20:50:00.000Z","authorization_code":"000000","payment_type_code":"VN","response_code":-1,"installments_number":0}"#;
    const STATUS_INITIALIZED: &str = r#"{"amount":1000,"status":"INITIALIZED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","accounting_date":"1130","transaction_date":"2026-11-30T20:46:22.776Z","installments_number":0}"#;
    const STATUS_NULLIFIED: &str = r#"{"vci":"TSY","amount":1000,"status":"NULLIFIED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1130","transaction_date":"2026-11-30T20:50:00.000Z","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0,"balance":0}"#;
    const STATUS_REVERSED: &str = r#"{"vci":"TSY","amount":1000,"status":"REVERSED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1130","transaction_date":"2026-11-30T20:50:00.000Z","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0}"#;
    /// Observed on Transbank's integration environment: the buyer paid on Webpay's page and came
    /// back, but the commerce has not committed yet. Still INITIALIZED, now with card data.
    const STATUS_PAID_NOT_COMMITTED: &str = r#"{"vci":"TSY","amount":1000,"status":"INITIALIZED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1130","transaction_date":"2026-11-30T21:06:55.215Z","payment_type_code":"VN","installments_number":0}"#;
    const STATUS_FAILED: &str = r#"{"amount":1000,"status":"FAILED","buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","response_code":-4,"installments_number":0}"#;

    fn test_auth() -> ConnectorAuthType {
        ConnectorAuthType::BodyKey {
            api_key: Secret::new("sample_api_key_secret".to_string()),
            key1: Secret::new("597055555532".to_string()),
        }
    }

    fn authorize_request_data(
        currency: enums::Currency,
        minor_amount: i64,
    ) -> PaymentsAuthorizeData {
        PaymentsAuthorizeData {
            payment_method_data: PaymentMethodData::CardRedirect(CardRedirectData::CardRedirect {}),
            amount: minor_amount,
            minor_amount: MinorUnit::new(minor_amount),
            order_tax_amount: None,
            email: None,
            customer_name: None,
            currency,
            confirm: true,
            capture_method: Some(enums::CaptureMethod::Automatic),
            router_return_url: Some(Secret::new("https://merchant.example/return".to_string())),
            webhook_url: None,
            complete_authorize_url: Some(Secret::new(COMPLETE_URL.to_string())),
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
            payment_method_type: Some(enums::PaymentMethodType::CardRedirect),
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

    fn complete_authorize_request_data(
        redirect_response: Option<CompleteAuthorizeRedirectResponse>,
    ) -> CompleteAuthorizeData {
        CompleteAuthorizeData {
            payment_method_data: None,
            amount: 1000,
            email: None,
            currency: enums::Currency::CLP,
            confirm: true,
            statement_descriptor_suffix: None,
            capture_method: Some(enums::CaptureMethod::Automatic),
            setup_future_usage: None,
            mandate_id: None,
            off_session: None,
            setup_mandate_details: None,
            redirect_response,
            browser_info: None,
            connector_transaction_id: Some(TOKEN.to_string()),
            connector_meta: None,
            complete_authorize_url: Some(Secret::new(COMPLETE_URL.to_string())),
            metadata: None,
            customer_acceptance: None,
            minor_amount: MinorUnit::new(1000),
            merchant_account_id: None,
            merchant_config_currency: None,
            threeds_method_comp_ind: None,
            request_incremental_authorization: false,
            authentication_data: None,
            payment_method_type: None,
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

    fn sync_request_data() -> PaymentsSyncData {
        PaymentsSyncData {
            connector_transaction_id: ResponseId::ConnectorTransactionId(TOKEN.to_string()),
            encoded_data: None,
            capture_method: None,
            connector_meta: None,
            sync_type: SyncRequestType::SinglePaymentSync,
            mandate_id: None,
            payment_method_type: None,
            currency: enums::Currency::CLP,
            payment_experience: None,
            split_payments: None,
            amount: MinorUnit::new(1000),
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

    fn refund_request_data(currency: enums::Currency, minor_refund_amount: i64) -> RefundsData {
        RefundsData {
            refund_id: "ref_wp1".to_string(),
            connector_transaction_id: TOKEN.to_string(),
            connector_refund_id: None,
            currency,
            payment_amount: 1000,
            reason: None,
            webhook_url: None,
            refund_amount: minor_refund_amount,
            connector_metadata: None,
            refund_connector_metadata: None,
            browser_info: None,
            split_refunds: None,
            minor_payment_amount: MinorUnit::new(1000),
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

    fn base_router_data<F, Req, Res>(
        request: Req,
        status: enums::AttemptStatus,
        reference: &str,
    ) -> RouterData<F, Req, Res> {
        RouterData {
            flow: std::marker::PhantomData,
            merchant_id: common_utils::id_type::MerchantId::try_from(std::borrow::Cow::from(
                "webpay",
            ))
            .unwrap(),
            customer_id: None,
            connector_customer: None,
            connector: "webpay".to_string(),
            payment_id: "pay_Q3bXmkf8yH2JD6x1Ns9V".to_string(),
            attempt_id: ATTEMPT_ID.to_string(),
            tenant_id: common_utils::id_type::TenantId::try_from_string("public".to_string())
                .unwrap(),
            status,
            payment_method: enums::PaymentMethod::CardRedirect,
            connector_auth_type: test_auth(),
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
            connector_request_reference_id: reference.to_string(),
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

    fn authorize_router_data(
        currency: enums::Currency,
        minor_amount: i64,
    ) -> PaymentsAuthorizeRouterData {
        base_router_data::<Authorize, _, PaymentsResponseData>(
            authorize_request_data(currency, minor_amount),
            enums::AttemptStatus::Started,
            ATTEMPT_ID,
        )
    }

    fn complete_router_data(
        redirect_response: Option<CompleteAuthorizeRedirectResponse>,
    ) -> PaymentsCompleteAuthorizeRouterData {
        base_router_data::<CompleteAuthorize, _, PaymentsResponseData>(
            complete_authorize_request_data(redirect_response),
            enums::AttemptStatus::AuthenticationPending,
            ATTEMPT_ID,
        )
    }

    fn sync_router_data(status: enums::AttemptStatus) -> PaymentsSyncRouterData {
        base_router_data::<PSync, _, PaymentsResponseData>(sync_request_data(), status, ATTEMPT_ID)
    }

    fn refund_router_data(
        currency: enums::Currency,
        minor_refund_amount: i64,
    ) -> RefundsRouterData<Execute> {
        let mut router_data = base_router_data::<Execute, _, RefundsResponseData>(
            refund_request_data(currency, minor_refund_amount),
            enums::AttemptStatus::Charged,
            "ref_wp1",
        );
        router_data.refund_id = Some("ref_wp1".to_string());
        router_data
    }

    /// The router data with this MCA metadata (`connector_meta_data`).
    fn with_account<F, Req, Res>(
        mut router_data: RouterData<F, Req, Res>,
        metadata: serde_json::Value,
    ) -> RouterData<F, Req, Res> {
        router_data.connector_meta_data = Some(Secret::new(metadata));
        router_data
    }

    const CHILD: &str = "597055555536";
    /// `mall_child_buy_order(ATTEMPT_ID)`.
    const CHILD_BUY_ORDER: &str = "cay_Q3bXmkf8yH2JD6x1Ns9V_1";

    fn mall_account() -> serde_json::Value {
        serde_json::json!({ "mall_child_commerce_code": CHILD })
    }

    fn mall_stored_metadata() -> serde_json::Value {
        serde_json::json!({
            "mall_child_commerce_code": CHILD,
            "mall_child_buy_order": CHILD_BUY_ORDER,
        })
    }

    fn create_body(router_data: &PaymentsAuthorizeRouterData) -> String {
        use hyperswitch_interfaces::{api::ConnectorIntegration, configs::Connectors};
        ConnectorIntegration::<Authorize, PaymentsAuthorizeData, PaymentsResponseData>::get_request_body(
            crate::connectors::webpay::Webpay::new(),
            router_data,
            &Connectors::default(),
        )
        .unwrap()
        .get_inner_value()
        .peek()
        .clone()
    }

    fn refund_body(
        router_data: &RefundsRouterData<Execute>,
    ) -> CustomResult<String, errors::ConnectorError> {
        use hyperswitch_interfaces::{api::ConnectorIntegration, configs::Connectors};
        ConnectorIntegration::<Execute, RefundsData, RefundsResponseData>::get_request_body(
            crate::connectors::webpay::Webpay::new(),
            router_data,
            &Connectors::default(),
        )
        .map(|body| body.get_inner_value().peek().clone())
    }

    fn major(value: &str) -> StringMajorUnit {
        // Same value the amount convertor produces: the type is only ever serialized, so
        // deserializing the string yields an identical value.
        serde_json::from_value(serde_json::json!(value)).unwrap()
    }

    fn query_return(query: &str) -> CompleteAuthorizeRedirectResponse {
        CompleteAuthorizeRedirectResponse {
            params: Some(Secret::new(query.to_string())),
            payload: None,
        }
    }

    fn form_return(body: serde_json::Value) -> CompleteAuthorizeRedirectResponse {
        CompleteAuthorizeRedirectResponse {
            params: Some(Secret::new(String::new())),
            payload: Some(body.into()),
        }
    }

    fn commit(
        router_data: PaymentsCompleteAuthorizeRouterData,
        body: &str,
    ) -> PaymentsCompleteAuthorizeRouterData {
        RouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayTransactionResponse>(body).unwrap(),
            data: router_data,
            http_code: 200,
        })
        .unwrap()
    }

    fn sync(status: enums::AttemptStatus, body: &str) -> PaymentsSyncRouterData {
        RouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayTransactionResponse>(body).unwrap(),
            data: sync_router_data(status),
            http_code: 200,
        })
        .unwrap()
    }

    fn refund(body: &str) -> RefundsRouterData<Execute> {
        RouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayRefundResponse>(body).unwrap(),
            data: refund_router_data(enums::Currency::CLP, 400),
            http_code: 200,
        })
        .unwrap()
    }

    fn expect_failure(error: Result<PaymentsResponseData, ErrorResponse>) -> ErrorResponse {
        match error {
            Err(error) => error,
            Ok(response) => panic!("expected an error response, got {response:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Auth, environment and identifiers
    // ------------------------------------------------------------------

    #[test]
    fn auth_reads_the_secret_from_api_key_and_the_commerce_code_from_key1() {
        let auth = WebpayAuthType::try_from(&test_auth()).unwrap();
        assert_eq!(auth.commerce_code.peek(), "597055555532");
        assert_eq!(auth.api_key_secret.peek(), "sample_api_key_secret");
    }

    #[test]
    fn auth_refuses_other_auth_types_and_empty_values() {
        let header_key = ConnectorAuthType::HeaderKey {
            api_key: Secret::new("secret".to_string()),
        };
        let empty_code = ConnectorAuthType::BodyKey {
            api_key: Secret::new("secret".to_string()),
            key1: Secret::new("  ".to_string()),
        };
        for auth in [header_key, empty_code] {
            let error = WebpayAuthType::try_from(&auth).err().unwrap();
            assert!(matches!(
                error.current_context(),
                errors::ConnectorError::FailedToObtainAuthType
            ));
        }
    }

    #[test]
    fn only_explicit_test_mode_uses_the_integration_environment() {
        assert_eq!(
            WebpayEnvironment::from_test_mode(Some(true)),
            WebpayEnvironment::Integration
        );
        assert_eq!(
            WebpayEnvironment::from_test_mode(Some(false)),
            WebpayEnvironment::Production
        );
        assert_eq!(
            WebpayEnvironment::from_test_mode(None),
            WebpayEnvironment::Production
        );
    }

    #[test]
    fn buy_order_is_the_attempt_id_when_it_fits() {
        assert_eq!(buy_order_from_attempt_id(ATTEMPT_ID), ATTEMPT_ID);
        assert_eq!(ATTEMPT_ID.len(), 26);
        assert!(is_valid_buy_order(ATTEMPT_ID));
    }

    #[test]
    fn buy_order_of_a_long_or_invalid_attempt_id_is_a_compliant_deterministic_hash() {
        let long_attempt = "pay_merchant_supplied_payment_reference_0001_1";
        let tenth_attempt = "pay_Q3bXmkf8yH2JD6x1Ns9V_10";
        let spaced_attempt = "order 15 de julio_1";
        let mut seen = Vec::new();
        for attempt_id in [long_attempt, tenth_attempt, spaced_attempt] {
            let buy_order = buy_order_from_attempt_id(attempt_id);
            assert_eq!(buy_order.len(), 26, "{buy_order}");
            assert!(buy_order.starts_with(HASHED_BUY_ORDER_PREFIX));
            assert!(is_valid_buy_order(&buy_order), "{buy_order}");
            assert_eq!(buy_order, buy_order_from_attempt_id(attempt_id));
            assert!(!seen.contains(&buy_order));
            seen.push(buy_order);
        }
    }

    #[test]
    fn buy_order_validation_follows_transbank_charset_and_length() {
        assert!(is_valid_buy_order("A1|_=&%.,~:/?[+!@()>-"));
        assert!(!is_valid_buy_order(""));
        assert!(!is_valid_buy_order("with space"));
        assert!(!is_valid_buy_order("ñandú"));
        assert!(!is_valid_buy_order("123456789012345678901234567"));
        assert!(is_valid_buy_order("12345678901234567890123456"));
    }

    #[test]
    fn session_id_is_the_payment_id_cut_to_61_characters() {
        assert_eq!(
            session_id_from_payment_id("pay_Q3bXmkf8yH2JD6x1Ns9V"),
            "pay_Q3bXmkf8yH2JD6x1Ns9V"
        );
        let long = "p".repeat(64);
        let session_id = session_id_from_payment_id(&long);
        assert_eq!(session_id.len(), 61);
        assert_eq!(session_id, "p".repeat(61));
    }

    // ------------------------------------------------------------------
    // Authorize
    // ------------------------------------------------------------------

    #[test]
    fn create_request_sends_clp_as_an_integer_and_the_complete_authorize_url() {
        let router_data = authorize_router_data(enums::Currency::CLP, 1000);
        let request =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "buy_order": ATTEMPT_ID,
                "session_id": "pay_Q3bXmkf8yH2JD6x1Ns9V",
                "amount": 1000,
                "return_url": COMPLETE_URL,
            })
        );
        assert_eq!(
            serde_json::to_string(&request.amount).unwrap(),
            "1000",
            "CLP must never be sent as 1000.0"
        );
    }

    #[test]
    fn the_connector_body_converts_minor_units_with_its_own_amount_convertor() {
        use hyperswitch_interfaces::{api::ConnectorIntegration, configs::Connectors};

        // Through the connector itself (`Webpay::new()` and its `StringMajorUnitForConnector`),
        // so a change of convertor or a zero-decimal regression (CLP sent as `1000.0`, which
        // Transbank rejects for a CLP commerce) shows up in the exact body sent.
        let connector = crate::connectors::webpay::Webpay::new();
        let connectors = Connectors::default();
        for (currency, minor_amount, expected_amount) in [
            (enums::Currency::CLP, 1000, "1000"),
            (enums::Currency::USD, 1050, "10.5"),
        ] {
            // Each currency on an account that charges it (a USD payment needs a USD code).
            let router_data = with_account(
                authorize_router_data(currency, minor_amount),
                serde_json::json!({ "commerce_currency": currency.to_string() }),
            );
            let body = ConnectorIntegration::<
                Authorize,
                PaymentsAuthorizeData,
                PaymentsResponseData,
            >::get_request_body(connector, &router_data, &connectors)
            .unwrap()
            .get_inner_value()
            .peek()
            .clone();
            assert_eq!(
                body,
                format!(
                    r#"{{"buy_order":"{ATTEMPT_ID}","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","amount":{expected_amount},"return_url":"{COMPLETE_URL}"}}"#
                ),
                "{currency}"
            );
        }
    }

    #[test]
    fn create_request_sends_usd_with_its_decimals() {
        let router_data = with_account(
            authorize_router_data(enums::Currency::USD, 1050),
            serde_json::json!({ "commerce_currency": "USD" }),
        );
        let request =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("10.50"), &router_data)))
                .unwrap();
        assert_eq!(serde_json::to_string(&request.amount).unwrap(), "10.5");
        assert_eq!(request.buy_order, ATTEMPT_ID);
        assert_eq!(request.return_url, COMPLETE_URL);
    }

    #[test]
    fn create_request_rejects_other_currencies() {
        let router_data = authorize_router_data(enums::Currency::PEN, 1000);
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("10.00"), &router_data)))
                .unwrap_err();
        match error.current_context() {
            errors::ConnectorError::CurrencyNotSupported { message, connector } => {
                assert_eq!(message, "PEN");
                assert_eq!(*connector, "Webpay");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn create_request_rejects_manual_capture() {
        let mut router_data = authorize_router_data(enums::Currency::CLP, 1000);
        router_data.request.capture_method = Some(enums::CaptureMethod::Manual);
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::NotSupported { message, .. } if message == "manual capture"
        ));
    }

    #[test]
    fn create_request_accepts_automatic_and_unset_capture() {
        for capture_method in [
            None,
            Some(enums::CaptureMethod::Automatic),
            Some(enums::CaptureMethod::SequentialAutomatic),
        ] {
            let mut router_data = authorize_router_data(enums::Currency::CLP, 1000);
            router_data.request.capture_method = capture_method;
            assert!(WebpayCreateRequest::try_from(&WebpayRouterData::from((
                major("1000"),
                &router_data
            )))
            .is_ok());
        }
    }

    #[test]
    fn create_request_rejects_other_payment_methods() {
        let mut router_data = authorize_router_data(enums::Currency::CLP, 1000);
        router_data.request.payment_method_data =
            PaymentMethodData::CardRedirect(CardRedirectData::Knet {});
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::NotImplemented(_)
        ));
    }

    #[test]
    fn create_request_requires_a_short_enough_complete_authorize_url() {
        let mut missing = authorize_router_data(enums::Currency::CLP, 1000);
        missing.request.complete_authorize_url = None;
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &missing)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::MissingRequiredField { field_name } if field_name == "complete_authorize_url"
        ));

        let mut too_long = authorize_router_data(enums::Currency::CLP, 1000);
        too_long.request.complete_authorize_url = Some(Secret::new(format!(
            "https://h.example/{}",
            "a".repeat(240)
        )));
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &too_long)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::InvalidDataFormat { field_name } if field_name == "complete_authorize_url"
        ));
    }

    #[test]
    fn create_request_refuses_a_reference_that_is_not_a_valid_buy_order() {
        let mut router_data = authorize_router_data(enums::Currency::CLP, 1000);
        router_data.connector_request_reference_id = "pay_with_a_reference_longer_than_26".into();
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::InvalidDataFormat { field_name } if field_name == "buy_order"
        ));
    }

    #[test]
    fn create_response_redirects_by_form_post_with_token_ws() {
        let response: WebpayCreateResponse =
            serde_json::from_str(&format!(r#"{{"token":"{TOKEN}","url":"{PAGE_URL}"}}"#)).unwrap();
        let router_data = RouterData::try_from(ResponseRouterData {
            response,
            data: authorize_router_data(enums::Currency::CLP, 1000),
            http_code: 200,
        })
        .unwrap();
        assert_eq!(
            router_data.status,
            enums::AttemptStatus::AuthenticationPending
        );
        match router_data.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_response_reference_id,
                connector_metadata,
                ..
            } => {
                assert_eq!(resource_id.get_connector_transaction_id().unwrap(), TOKEN);
                assert_eq!(connector_response_reference_id.as_deref(), Some(ATTEMPT_ID));
                assert_eq!(connector_metadata, None);
                match *redirection_data {
                    Some(RedirectForm::Form {
                        endpoint,
                        method,
                        form_fields,
                    }) => {
                        assert_eq!(endpoint.peek(), PAGE_URL);
                        assert_eq!(method, Method::Post);
                        let fields: HashMap<String, String> = form_fields
                            .into_iter()
                            .map(|(key, value)| (key, value.peek().clone()))
                            .collect();
                        assert_eq!(
                            fields,
                            HashMap::from([(TOKEN_WS.to_string(), TOKEN.to_string())])
                        );
                    }
                    other => panic!("expected a form redirect, got {other:?}"),
                }
            }
            other => panic!("expected a transaction response, got {other:?}"),
        }
    }

    #[test]
    fn create_response_without_token_is_an_error() {
        let response: WebpayCreateResponse =
            serde_json::from_str(&format!(r#"{{"token":"","url":"{PAGE_URL}"}}"#)).unwrap();
        let result = RouterData::try_from(ResponseRouterData {
            response,
            data: authorize_router_data(enums::Currency::CLP, 1000),
            http_code: 200,
        });
        assert!(matches!(
            result.unwrap_err().current_context(),
            errors::ConnectorError::ResponseHandlingFailed
        ));
    }

    // ------------------------------------------------------------------
    // Return classification
    // ------------------------------------------------------------------

    #[test]
    fn a_return_with_only_token_ws_is_committed_from_query_or_form() {
        assert_eq!(
            classify_return(Some(&format!("token_ws={TOKEN}")), None),
            WebpayReturn::Commit {
                token: TOKEN.to_string()
            }
        );
        let form = serde_json::json!({ "token_ws": TOKEN });
        assert_eq!(
            classify_return(Some(""), Some(&form)),
            WebpayReturn::Commit {
                token: TOKEN.to_string()
            }
        );
    }

    fn abort_query() -> String {
        format!("TBK_TOKEN={TOKEN}&TBK_ORDEN_COMPRA={ATTEMPT_ID}&TBK_ID_SESION=pay_1")
    }

    fn timeout_query() -> String {
        format!("TBK_ORDEN_COMPRA={ATTEMPT_ID}&TBK_ID_SESION=pay_1")
    }

    fn form_error_query() -> String {
        format!("token_ws={TOKEN}&{}", abort_query())
    }

    fn returned_with(
        query: &str,
        status: enums::AttemptStatus,
    ) -> PaymentsCompleteAuthorizeRouterData {
        let mut router_data = complete_router_data(Some(query_return(query)));
        router_data.status = status;
        router_data
    }

    /// The documented unpaid returns and the code each one ends with.
    fn unpaid_returns() -> [(String, &'static str, &'static str); 3] {
        [
            (abort_query(), "TBK_ABORTED", ABORTED_ERROR_MESSAGE),
            (timeout_query(), "TBK_TIMEOUT", TIMEOUT_ERROR_MESSAGE),
            (form_error_query(), "TBK_FORM_ERROR", FORM_ERROR_MESSAGE),
        ]
    }

    #[test]
    fn unpaid_returns_are_classified_from_query_or_form() {
        let aborted = WebpayReturn::Aborted {
            token: TOKEN.to_string(),
        };
        assert_eq!(classify_return(Some(&abort_query()), None), aborted);
        let form = serde_json::json!({
            "TBK_TOKEN": TOKEN,
            "TBK_ORDEN_COMPRA": ATTEMPT_ID,
            "TBK_ID_SESION": "pay_1",
        });
        assert_eq!(classify_return(None, Some(&form)), aborted);
        assert_eq!(
            classify_return(Some(&timeout_query()), None),
            WebpayReturn::TimedOut {
                buy_order: Some(ATTEMPT_ID.to_string())
            }
        );
        // One parameter in the query string, the other in the body: both are read.
        let form = serde_json::json!({ "TBK_TOKEN": TOKEN });
        assert_eq!(
            classify_return(Some(&format!("token_ws={TOKEN}")), Some(&form)),
            WebpayReturn::FormError {
                token: TOKEN.to_string()
            }
        );
    }

    /// Read, never committed: the read decides, because another return may have committed the
    /// transaction already.
    #[test]
    fn an_unpaid_return_reads_the_transaction_and_ends_failed_only_if_it_is_not_paid() {
        for (query, code, message) in unpaid_returns() {
            let waiting = || returned_with(&query, enums::AttemptStatus::AuthenticationPending);
            assert!(matches!(
                complete_authorize_action(&waiting()).unwrap(),
                WebpayCompleteAction::StatusCheck { token, .. } if token == TOKEN
            ));

            let unpaid = commit(waiting(), STATUS_INITIALIZED);
            assert_eq!(unpaid.status, enums::AttemptStatus::Failure, "{query}");
            let error = expect_failure(unpaid.response);
            assert_eq!(error.code, code);
            assert_eq!(error.message, message);
            assert_eq!(error.connector_transaction_id.as_deref(), Some(TOKEN));

            let paid = commit(waiting(), COMMIT_APPROVED);
            assert_eq!(paid.status, enums::AttemptStatus::Charged, "{query}");

            let no_outcome = commit(waiting(), "{}");
            assert_eq!(
                no_outcome.status,
                enums::AttemptStatus::AuthenticationPending,
                "{query}"
            );
            assert!(no_outcome.response.is_ok());
        }
    }

    /// `Pending`: a commit or a read had no known result, so Transbank may have charged.
    #[test]
    fn a_pending_attempt_can_still_be_committed_by_the_buyers_return() {
        let pending = || returned_with(&format!("token_ws={TOKEN}"), enums::AttemptStatus::Pending);
        assert_eq!(
            complete_authorize_action(&pending()).unwrap(),
            WebpayCompleteAction::Commit {
                token: TOKEN.to_string()
            }
        );
        // Transbank's commit is idempotent: the answer to the second one decides.
        assert_eq!(
            commit(pending(), COMMIT_APPROVED).status,
            enums::AttemptStatus::Charged
        );
        let rejected = commit(pending(), COMMIT_REJECTED);
        assert_eq!(rejected.status, enums::AttemptStatus::Failure);
        assert_eq!(expect_failure(rejected.response).code, "-1");
        for body in ["{}", STATUS_INITIALIZED, STATUS_PAID_NOT_COMMITTED] {
            let router_data = commit(pending(), body);
            assert_eq!(router_data.status, enums::AttemptStatus::Pending, "{body}");
            assert!(router_data.response.is_ok(), "{body}");
        }
    }

    /// Transbank shows the buyer's card data from the moment the buyer pays, before any commit:
    /// a transaction that carries it may have a commit still running, one that does not cannot.
    #[test]
    fn an_unpaid_return_fails_only_a_transaction_the_buyer_never_paid() {
        let mall_paid = MALL_STATUS_INITIALIZED.replacen(
            '{',
            r#"{"vci":"TSY","card_detail":{"card_number":"6623"},"#,
            1,
        );
        for (query, code, _) in unpaid_returns() {
            for status in [
                enums::AttemptStatus::AuthenticationPending,
                enums::AttemptStatus::Pending,
            ] {
                let never_paid = commit(returned_with(&query, status), STATUS_INITIALIZED);
                assert_eq!(never_paid.status, enums::AttemptStatus::Failure, "{query}");
                assert_eq!(expect_failure(never_paid.response).code, code);

                for paid in [STATUS_PAID_NOT_COMMITTED, mall_paid.as_str(), "{}"] {
                    let router_data = commit(returned_with(&query, status), paid);
                    assert_eq!(router_data.status, status, "{query} {paid}");
                    assert!(router_data.response.is_ok(), "{query} {paid}");
                }
                assert_eq!(
                    commit(returned_with(&query, status), COMMIT_APPROVED).status,
                    enums::AttemptStatus::Charged
                );
            }
        }
    }

    #[test]
    fn a_return_to_a_cancelled_payment_is_refused_before_any_call() {
        let mut queries: Vec<String> = unpaid_returns().into_iter().map(|case| case.0).collect();
        queries.extend([format!("token_ws={TOKEN}"), String::new()]);
        for status in [
            enums::AttemptStatus::Voided,
            enums::AttemptStatus::VoidedPostCharge,
            enums::AttemptStatus::VoidInitiated,
            enums::AttemptStatus::Expired,
        ] {
            for query in &queries {
                let error = complete_authorize_action(&returned_with(query, status)).unwrap_err();
                assert!(
                    matches!(
                        error.current_context(),
                        errors::ConnectorError::FlowNotSupported { .. }
                    ),
                    "{status:?} {query}"
                );
            }
        }
    }

    /// A sync must not reopen it (a later return would commit); money Transbank does hold is
    /// still reported.
    #[test]
    fn a_status_read_never_reopens_a_cancelled_payment() {
        for status in [
            enums::AttemptStatus::Voided,
            enums::AttemptStatus::VoidedPostCharge,
            enums::AttemptStatus::VoidInitiated,
            enums::AttemptStatus::Expired,
        ] {
            for body in [
                STATUS_INITIALIZED,
                STATUS_PAID_NOT_COMMITTED,
                STATUS_FAILED,
                STATUS_REVERSED,
                STATUS_NULLIFIED,
                "{}",
            ] {
                let router_data = sync(status, body);
                assert_eq!(router_data.status, status, "{body}");
                assert!(router_data.response.is_ok(), "{body}");
            }
            assert_eq!(
                sync(status, COMMIT_APPROVED).status,
                enums::AttemptStatus::Charged
            );
        }
    }

    #[test]
    fn a_commit_answer_that_does_not_settle_the_payment_stays_pending() {
        let captured = COMMIT_APPROVED.replace("AUTHORIZED", "CAPTURED");
        let partially_nullified = COMMIT_APPROVED.replace("AUTHORIZED", "PARTIALLY_NULLIFIED");
        for body in [
            STATUS_INITIALIZED,
            captured.as_str(),
            partially_nullified.as_str(),
        ] {
            let router_data = commit(plain_complete_router_data(), body);
            assert_eq!(router_data.status, enums::AttemptStatus::Pending, "{body}");
            assert!(router_data.response.is_ok(), "{body}");
        }
        let rejected = STATUS_INITIALIZED.replacen('{', r#"{"response_code":-1,"#, 1);
        assert_eq!(
            commit(plain_complete_router_data(), &rejected).status,
            enums::AttemptStatus::Failure
        );
    }

    /// Transbank keeps the rest of a partially nullified payment.
    #[test]
    fn psync_of_a_partially_nullified_transaction_never_charged_here_is_charged() {
        for status in [
            enums::AttemptStatus::AuthenticationPending,
            enums::AttemptStatus::Pending,
        ] {
            let router_data = sync(status, STATUS_PARTIALLY_NULLIFIED);
            assert_eq!(router_data.status, enums::AttemptStatus::Charged);
            assert!(router_data.response.is_ok());
        }
    }

    #[test]
    fn a_nullified_refund_without_a_code_stays_pending() {
        let router_data = refund(r#"{"type":"NULLIFIED","authorization_code":"123456"}"#);
        let response = router_data.response.unwrap();
        assert_eq!(response.refund_status, enums::RefundStatus::Pending);
        assert_eq!(response.connector_refund_id, "123456");
    }

    #[test]
    fn an_unpaid_return_of_another_transaction_does_not_fail_the_attempt() {
        let other = "0".repeat(64);
        for query in [
            abort_query().replace(TOKEN, &other),
            form_error_query()
                .replace(&format!("TBK_TOKEN={TOKEN}"), &format!("TBK_TOKEN={other}")),
            timeout_query().replace(ATTEMPT_ID, "pay_other_1"),
            "TBK_ID_SESION=pay_1".to_string(),
        ] {
            let router_data = commit(
                returned_with(&query, enums::AttemptStatus::AuthenticationPending),
                STATUS_INITIALIZED,
            );
            assert_eq!(
                router_data.status,
                enums::AttemptStatus::AuthenticationPending,
                "{query}"
            );
            assert!(router_data.response.is_ok(), "{query}");
        }
    }

    fn webpay_response(status_code: u16, body: &str) -> hyperswitch_interfaces::types::Response {
        hyperswitch_interfaces::types::Response {
            headers: None,
            response: bytes::Bytes::from(body.to_owned()),
            status_code,
        }
    }

    /// The router fails an attempt on any CompleteAuthorize error that carries no attempt
    /// status, and the commit (or the read after it) may be of a transaction already charged.
    #[test]
    fn a_complete_authorize_error_leaves_the_attempt_pending_unless_the_buyer_aborted() {
        use hyperswitch_interfaces::api::ConnectorIntegration;
        let error = |status_code: u16, body: &str| {
            ConnectorIntegration::<
                CompleteAuthorize,
                CompleteAuthorizeData,
                PaymentsResponseData,
            >::get_error_response(
                crate::connectors::webpay::Webpay::new(),
                webpay_response(status_code, body),
                None,
            )
            .unwrap()
        };
        for (status_code, body) in [
            (401, r#"{"error_message":"Not Authorized"}"#),
            (404, r#"{"error_message":"Transaction not found"}"#),
            (
                422,
                r#"{"error_message":"Transaction already locked by another process"}"#,
            ),
            (422, r#"{"error_message":"Connection aborted"}"#),
            (429, "slow down"),
            (520, "<html></html>"),
        ] {
            let error = error(status_code, body);
            assert_eq!(
                error.attempt_status,
                Some(enums::AttemptStatus::Pending),
                "{status_code}"
            );
            assert_eq!(error.status_code, status_code);
        }
        let aborted = error(
            422,
            r#"{"error_message":"Invalid finished state: ABORTED"}"#,
        );
        assert_eq!(aborted.attempt_status, None);
        assert_eq!(aborted.message, "Invalid finished state: ABORTED");
    }

    #[test]
    fn an_unreadable_commit_body_stays_pending_and_an_unreadable_read_is_an_error() {
        use hyperswitch_interfaces::api::ConnectorIntegration;
        let handle = |query: &str, body: &str| {
            ConnectorIntegration::<
                CompleteAuthorize,
                CompleteAuthorizeData,
                PaymentsResponseData,
            >::handle_response(
                crate::connectors::webpay::Webpay::new(),
                &returned_with(query, enums::AttemptStatus::AuthenticationPending),
                None,
                webpay_response(200, body),
            )
        };
        for body in ["", "null", "<html></html>", r#"{"response_code":"0"}"#] {
            let router_data = handle(&format!("token_ws={TOKEN}"), body).unwrap();
            assert_eq!(router_data.status, enums::AttemptStatus::Pending, "{body}");
            assert!(router_data.response.is_ok(), "{body}");
            assert!(handle("", body).is_err(), "{body}");
        }
    }

    #[test]
    fn an_unrecognised_return_only_reads_the_status() {
        assert_eq!(classify_return(Some(""), None), WebpayReturn::Unknown);
        assert_eq!(
            classify_return(
                Some("token_ws="),
                Some(&serde_json::json!({ "other": "x" }))
            ),
            WebpayReturn::Unknown
        );
        assert_eq!(
            complete_authorize_action(&complete_router_data(Some(query_return("")))).unwrap(),
            WebpayCompleteAction::StatusCheck {
                token: TOKEN.to_string(),
                unpaid: None,
            }
        );
        assert_eq!(
            complete_authorize_action(&complete_router_data(None)).unwrap(),
            WebpayCompleteAction::StatusCheck {
                token: TOKEN.to_string(),
                unpaid: None,
            }
        );
    }

    #[test]
    fn complete_authorize_commits_only_the_token_created_for_the_attempt() {
        assert_eq!(
            complete_authorize_action(&complete_router_data(Some(form_return(
                serde_json::json!({ "token_ws": TOKEN })
            ))))
            .unwrap(),
            WebpayCompleteAction::Commit {
                token: TOKEN.to_string()
            }
        );
        let error = complete_authorize_action(&complete_router_data(Some(query_return(&format!(
            "token_ws={OTHER_TOKEN}"
        )))))
        .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::InvalidDataFormat { field_name } if field_name == "token_ws"
        ));
        for not_paid in [
            format!("TBK_TOKEN={TOKEN}"),
            format!("TBK_ORDEN_COMPRA={ATTEMPT_ID}&TBK_ID_SESION=pay_1"),
            format!("token_ws={TOKEN}&TBK_TOKEN={TOKEN}"),
        ] {
            assert!(
                matches!(
                    complete_authorize_action(&complete_router_data(Some(query_return(&not_paid))))
                        .unwrap(),
                    WebpayCompleteAction::StatusCheck { token, .. } if token == TOKEN
                ),
                "{not_paid}"
            );
        }
    }

    #[test]
    fn complete_authorize_needs_the_stored_token() {
        let mut router_data =
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}"))));
        router_data.request.connector_transaction_id = None;
        assert!(matches!(
            complete_authorize_action(&router_data)
                .unwrap_err()
                .current_context(),
            errors::ConnectorError::MissingConnectorTransactionID
        ));
    }

    // ------------------------------------------------------------------
    // Commit and status mapping
    // ------------------------------------------------------------------

    #[test]
    fn an_authorized_commit_with_response_code_0_is_charged() {
        let router_data = commit(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            COMMIT_APPROVED,
        );
        assert_eq!(router_data.status, enums::AttemptStatus::Charged);
        match router_data.response.unwrap() {
            PaymentsResponseData::TransactionResponse {
                resource_id,
                redirection_data,
                connector_metadata,
                connector_response_reference_id,
                ..
            } => {
                assert_eq!(resource_id.get_connector_transaction_id().unwrap(), TOKEN);
                assert!(redirection_data.is_none());
                assert_eq!(connector_response_reference_id.as_deref(), Some(ATTEMPT_ID));
                assert_eq!(
                    connector_metadata,
                    Some(serde_json::json!({
                        "authorization_code": "1213",
                        "payment_type_code": "VN",
                        "installments_number": 0,
                    }))
                );
            }
            other => panic!("expected a transaction response, got {other:?}"),
        }
    }

    #[test]
    fn a_rejected_commit_fails_with_the_response_code_and_a_readable_message() {
        let router_data = commit(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            COMMIT_REJECTED,
        );
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "-1");
        assert_eq!(
            error.message,
            "Rejected: possible error in the transaction data"
        );
        assert_eq!(error.reason.as_deref(), Some(error.message.as_str()));
        assert_eq!(error.attempt_status, Some(enums::AttemptStatus::Failure));
        assert_eq!(error.connector_transaction_id.as_deref(), Some(TOKEN));
        assert_eq!(
            error.connector_response_reference_id.as_deref(),
            Some(ATTEMPT_ID)
        );
        assert_eq!(error.status_code, 200);
    }

    #[test]
    fn an_authorized_commit_with_a_non_zero_code_is_not_charged() {
        let body = COMMIT_APPROVED.replace(r#""response_code":0"#, r#""response_code":-4"#);
        let router_data = commit(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            &body,
        );
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "-4");
        assert_eq!(error.message, "Rejected by the card issuer");
    }

    #[test]
    fn a_commit_that_is_not_authorized_fails_even_with_response_code_0() {
        let body = COMMIT_APPROVED.replace("AUTHORIZED", "REVERSED");
        let router_data = commit(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            &body,
        );
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "REVERSED");
        assert_eq!(error.message, "The Webpay transaction is REVERSED");
    }

    #[test]
    fn a_status_check_of_an_unpaid_return_keeps_an_initialized_transaction_pending() {
        let router_data = commit(
            complete_router_data(Some(query_return(""))),
            STATUS_INITIALIZED,
        );
        assert_eq!(
            router_data.status,
            enums::AttemptStatus::AuthenticationPending
        );
        assert!(router_data.response.is_ok());
    }

    #[test]
    fn psync_keeps_an_initialized_transaction_pending() {
        // Also after the buyer paid but before the commit: Transbank only authorizes on the
        // commit, so the sync never charges an uncommitted transaction.
        for body in [STATUS_INITIALIZED, STATUS_PAID_NOT_COMMITTED] {
            let router_data = sync(enums::AttemptStatus::AuthenticationPending, body);
            assert_eq!(
                router_data.status,
                enums::AttemptStatus::AuthenticationPending,
                "{body}"
            );
            match router_data.response.unwrap() {
                PaymentsResponseData::TransactionResponse {
                    resource_id,
                    connector_metadata,
                    ..
                } => {
                    assert_eq!(resource_id.get_connector_transaction_id().unwrap(), TOKEN);
                    assert_eq!(connector_metadata, None);
                }
                other => panic!("expected a transaction response, got {other:?}"),
            }
        }
    }

    #[test]
    fn psync_of_an_authorized_transaction_with_code_0_is_charged() {
        let router_data = sync(enums::AttemptStatus::AuthenticationPending, COMMIT_APPROVED);
        assert_eq!(router_data.status, enums::AttemptStatus::Charged);
        assert!(router_data.response.is_ok());
    }

    #[test]
    fn psync_of_a_failed_transaction_fails_with_its_code() {
        let router_data = sync(enums::AttemptStatus::AuthenticationPending, STATUS_FAILED);
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "-4");
        assert_eq!(error.message, "Rejected by the card issuer");
    }

    /// Transbank may have charged: a definitive failure would never be read again, so the
    /// attempt waits for a status read.
    #[test]
    fn a_commit_without_a_recognizable_outcome_stays_pending() {
        let no_status = r#"{"buy_order":"pay_1","response_code":0}"#;
        let new_status = COMMIT_APPROVED.replace("AUTHORIZED", "SOMETHING_NEW");
        let no_response_code = COMMIT_APPROVED.replace(r#""response_code":0,"#, "");
        let no_details = r#"{"vci":"TSY","details":[],"buy_order":"pay_1"}"#;
        let mall_without_status = MALL_COMMIT_APPROVED.replace(r#""status":"AUTHORIZED","#, "");
        for (router_data, body) in [
            (plain_complete_router_data(), "{}"),
            (plain_complete_router_data(), no_status),
            (plain_complete_router_data(), new_status.as_str()),
            (plain_complete_router_data(), no_response_code.as_str()),
            (mall_complete_router_data(), no_details),
            (mall_complete_router_data(), mall_without_status.as_str()),
        ] {
            let router_data = commit(router_data, body);
            assert_eq!(router_data.status, enums::AttemptStatus::Pending, "{body}");
            match router_data.response.unwrap() {
                PaymentsResponseData::TransactionResponse { resource_id, .. } => {
                    assert_eq!(resource_id.get_connector_transaction_id().unwrap(), TOKEN);
                }
                other => panic!("expected a transaction response, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_commit_with_a_rejection_code_fails_even_without_a_status() {
        let body = COMMIT_REJECTED.replace(r#""status":"FAILED","#, "");
        let router_data = commit(plain_complete_router_data(), &body);
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        assert_eq!(expect_failure(router_data.response).code, "-1");
    }

    /// The status read that resolves a commit left pending.
    #[test]
    fn psync_resolves_a_commit_left_pending() {
        let charged = sync(enums::AttemptStatus::Pending, COMMIT_APPROVED);
        assert_eq!(charged.status, enums::AttemptStatus::Charged);
        let failed = sync(enums::AttemptStatus::Pending, COMMIT_REJECTED);
        assert_eq!(failed.status, enums::AttemptStatus::Failure);
        assert_eq!(expect_failure(failed.response).code, "-1");
        let no_response_code = COMMIT_APPROVED.replace(r#""response_code":0,"#, "");
        let unresolved = sync(enums::AttemptStatus::Pending, &no_response_code);
        assert_eq!(unresolved.status, enums::AttemptStatus::Pending);
        assert!(unresolved.response.is_ok());
    }

    #[test]
    fn a_status_read_never_erases_the_stored_authorization_data() {
        let stored = serde_json::json!({
            "authorization_code": "1213",
            "payment_type_code": "VN",
            "installments_number": 3,
        });
        for body in [r#"{"status":"AUTHORIZED","response_code":0}"#, "{}"] {
            let mut data = sync_router_data(enums::AttemptStatus::Charged);
            data.request.connector_meta = Some(stored.clone());
            let router_data: PaymentsSyncRouterData = RouterData::try_from(ResponseRouterData {
                response: serde_json::from_str::<WebpayTransactionResponse>(body).unwrap(),
                data,
                http_code: 200,
            })
            .unwrap();
            assert_eq!(
                transaction_metadata(&router_data.response),
                Some(stored.clone()),
                "{body}"
            );
        }
    }

    #[test]
    fn only_a_status_that_denies_the_charge_contradicts_a_charged_payment() {
        let contradicts = |body: &str| {
            contradicts_charge(
                &serde_json::from_str::<WebpayTransactionResponse>(body)
                    .unwrap()
                    .transaction(),
            )
        };
        let captured = COMMIT_APPROVED.replace("AUTHORIZED", "CAPTURED");
        for body in [
            COMMIT_APPROVED,
            captured.as_str(),
            STATUS_NULLIFIED,
            STATUS_REVERSED,
            STATUS_PARTIALLY_NULLIFIED,
        ] {
            assert!(!contradicts(body), "{body}");
        }
        let rejected_code =
            COMMIT_APPROVED.replace(r#""response_code":0"#, r#""response_code":-1"#);
        for body in [
            STATUS_FAILED,
            STATUS_INITIALIZED,
            COMMIT_REJECTED,
            rejected_code.as_str(),
            "{}",
        ] {
            assert!(contradicts(body), "{body}");
        }
    }

    fn plain_complete_router_data() -> PaymentsCompleteAuthorizeRouterData {
        complete_router_data(Some(query_return(&format!("token_ws={TOKEN}"))))
    }

    #[test]
    fn psync_keeps_a_charged_payment_charged_after_its_refunds() {
        let partially_nullified =
            STATUS_NULLIFIED.replace(r#""NULLIFIED""#, r#""PARTIALLY_NULLIFIED""#);
        for body in [
            STATUS_NULLIFIED,
            STATUS_REVERSED,
            partially_nullified.as_str(),
        ] {
            let router_data = sync(enums::AttemptStatus::Charged, body);
            assert_eq!(router_data.status, enums::AttemptStatus::Charged, "{body}");
            assert!(router_data.response.is_ok(), "{body}");
        }
    }

    #[test]
    fn psync_of_a_reversed_transaction_never_charged_here_fails() {
        let router_data = sync(enums::AttemptStatus::AuthenticationPending, STATUS_REVERSED);
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "REVERSED");
    }

    #[test]
    fn psync_keeps_the_status_on_an_unknown_transaction_status() {
        let body = STATUS_INITIALIZED.replace("INITIALIZED", "SOMETHING_NEW");
        let router_data = sync(enums::AttemptStatus::AuthenticationPending, &body);
        assert_eq!(
            router_data.status,
            enums::AttemptStatus::AuthenticationPending
        );
        assert!(router_data.response.is_ok());
    }

    // ------------------------------------------------------------------
    // Commerce currency (T8): Transbank's create has no currency field, the commerce code's
    // currency decides, so a payment in another currency is refused before any call.
    // ------------------------------------------------------------------

    fn connectors_with_hosts() -> hyperswitch_interfaces::configs::Connectors {
        let mut connectors = hyperswitch_interfaces::configs::Connectors::default();
        connectors.webpay.base_url = "https://webpay3g.transbank.cl".to_string();
        connectors.webpay.secondary_base_url = "https://webpay3gint.transbank.cl".to_string();
        connectors
    }

    fn assert_currency_refused(
        error: &error_stack::Report<errors::ConnectorError>,
        currency: &str,
        account: &str,
    ) {
        match error.current_context() {
            errors::ConnectorError::CurrencyNotSupported { message, connector } => {
                assert!(message.contains(currency), "{message}");
                assert!(message.contains(account), "{message}");
                assert_eq!(*connector, "Webpay");
            }
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn a_usd_payment_on_a_default_clp_account_is_refused_before_any_request() {
        use hyperswitch_interfaces::api::ConnectorIntegration;

        let router_data = authorize_router_data(enums::Currency::USD, 1050);
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("10.50"), &router_data)))
                .unwrap_err();
        assert_currency_refused(&error, "USD", "CLP");
        // No request is built, so nothing reaches Transbank.
        let error = ConnectorIntegration::<Authorize, PaymentsAuthorizeData, PaymentsResponseData>::build_request(
            crate::connectors::webpay::Webpay::new(),
            &router_data,
            &connectors_with_hosts(),
        )
        .unwrap_err();
        assert_currency_refused(&error, "USD", "CLP");
    }

    #[test]
    fn a_clp_payment_on_a_usd_account_is_refused() {
        let router_data = with_account(
            authorize_router_data(enums::Currency::CLP, 1000),
            serde_json::json!({ "commerce_currency": "USD" }),
        );
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap_err();
        assert_currency_refused(&error, "CLP", "USD");
    }

    #[test]
    fn a_usd_account_sends_usd_with_cents_and_clp_accounts_send_integers() {
        let usd = with_account(
            authorize_router_data(enums::Currency::USD, 1050),
            serde_json::json!({ "commerce_currency": "usd" }),
        );
        assert_eq!(
            create_body(&usd),
            format!(
                r#"{{"buy_order":"{ATTEMPT_ID}","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","amount":10.5,"return_url":"{COMPLETE_URL}"}}"#
            )
        );
        let default_clp = authorize_router_data(enums::Currency::CLP, 1000);
        let declared_clp = with_account(
            authorize_router_data(enums::Currency::CLP, 1000),
            serde_json::json!({ "commerce_currency": "CLP" }),
        );
        let expected = format!(
            r#"{{"buy_order":"{ATTEMPT_ID}","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","amount":1000,"return_url":"{COMPLETE_URL}"}}"#
        );
        assert_eq!(create_body(&default_clp), expected);
        assert_eq!(create_body(&declared_clp), expected);
    }

    #[test]
    fn the_account_config_reads_the_mall_store_and_the_currency() {
        let parse = |metadata: Option<serde_json::Value>| {
            WebpayAccountConfig::try_from(&metadata.map(Secret::new))
        };
        assert_eq!(
            parse(None).unwrap(),
            WebpayAccountConfig {
                mall_child_commerce_code: None,
                commerce_currency: enums::Currency::CLP,
            }
        );
        assert_eq!(
            parse(Some(serde_json::json!({
                "mall_child_commerce_code": " 597055555536 ",
                "commerce_currency": "usd",
                "unrelated": 1,
            })))
            .unwrap(),
            WebpayAccountConfig {
                mall_child_commerce_code: Some(CHILD.to_string()),
                commerce_currency: enums::Currency::USD,
            }
        );
        assert_eq!(
            parse(Some(
                serde_json::json!({ "mall_child_commerce_code": "", "commerce_currency": "" })
            ))
            .unwrap(),
            WebpayAccountConfig {
                mall_child_commerce_code: None,
                commerce_currency: enums::Currency::CLP,
            }
        );
        for bad in [
            serde_json::json!({ "commerce_currency": "EUR" }),
            serde_json::json!({ "commerce_currency": 1 }),
            serde_json::json!({ "mall_child_commerce_code": "5970-555" }),
        ] {
            let error = parse(Some(bad.clone())).unwrap_err();
            assert!(
                matches!(
                    error.current_context(),
                    errors::ConnectorError::InvalidConnectorConfig { .. }
                ),
                "{bad}"
            );
        }
        // A misconfigured account refuses payments before any call.
        let router_data = with_account(
            authorize_router_data(enums::Currency::CLP, 1000),
            serde_json::json!({ "commerce_currency": "EUR" }),
        );
        let error =
            WebpayCreateRequest::try_from(&WebpayRouterData::from((major("1000"), &router_data)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::InvalidConnectorConfig { .. }
        ));
    }

    // ------------------------------------------------------------------
    // Webpay Plus Mall (T7): the account's commerce code is the mall (parent); the store
    // (child) travels in `details` and in the refund body.
    // ------------------------------------------------------------------

    /// Observed on Transbank's integration environment (mall 597055555535, store 597055555536).
    const MALL_COMMIT_APPROVED: &str = r#"{"vci":"TSY","details":[{"amount":1000,"status":"AUTHORIZED","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0,"commerce_code":"597055555536","buy_order":"cay_Q3bXmkf8yH2JD6x1Ns9V_1"}],"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1201","transaction_date":"2026-12-01T13:50:45.599Z"}"#;
    const MALL_COMMIT_REJECTED: &str = r#"{"vci":"TSY","details":[{"amount":1000,"status":"FAILED","authorization_code":"000000","payment_type_code":"VN","response_code":-1,"installments_number":0,"commerce_code":"597055555536","buy_order":"cay_Q3bXmkf8yH2JD6x1Ns9V_1"}],"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"0568"},"accounting_date":"1201","transaction_date":"2026-12-01T13:51:47.000Z"}"#;
    const MALL_STATUS_INITIALIZED: &str = r#"{"details":[{"amount":1000,"status":"INITIALIZED","installments_number":0,"commerce_code":"597055555536","buy_order":"cay_Q3bXmkf8yH2JD6x1Ns9V_1"}],"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","accounting_date":"1201","transaction_date":"2026-12-01T13:50:30.701Z"}"#;
    const MALL_STATUS_PARTIALLY_NULLIFIED: &str = r#"{"vci":"TSY","details":[{"amount":1000,"status":"PARTIALLY_NULLIFIED","balance":600,"authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0,"commerce_code":"597055555536","buy_order":"cay_Q3bXmkf8yH2JD6x1Ns9V_1"}],"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1201","transaction_date":"2026-12-01T13:50:45.599Z"}"#;
    const MALL_STATUS_REVERSED: &str = r#"{"vci":"TSY","details":[{"amount":1000,"status":"REVERSED","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0,"commerce_code":"597055555536","buy_order":"cay_Q3bXmkf8yH2JD6x1Ns9V_1"}],"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1201","transaction_date":"2026-12-01T13:53:00.000Z"}"#;

    fn mall_complete_router_data() -> PaymentsCompleteAuthorizeRouterData {
        let mut router_data = with_account(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            mall_account(),
        );
        router_data.request.connector_meta = Some(mall_stored_metadata());
        router_data
    }

    fn mall_sync(status: enums::AttemptStatus, body: &str) -> PaymentsSyncRouterData {
        let mut data = with_account(sync_router_data(status), mall_account());
        data.request.connector_meta = Some(mall_stored_metadata());
        RouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayTransactionResponse>(body).unwrap(),
            data,
            http_code: 200,
        })
        .unwrap()
    }

    fn transaction_metadata(
        response: &Result<PaymentsResponseData, ErrorResponse>,
    ) -> Option<serde_json::Value> {
        match response {
            Ok(PaymentsResponseData::TransactionResponse {
                connector_metadata, ..
            }) => connector_metadata.clone(),
            other => panic!("expected a transaction response, got {other:?}"),
        }
    }

    #[test]
    fn the_store_buy_order_is_deterministic_valid_and_distinct_from_the_mall_one() {
        assert_eq!(mall_child_buy_order(ATTEMPT_ID), CHILD_BUY_ORDER);
        assert_eq!(
            mall_child_buy_order(ATTEMPT_ID),
            mall_child_buy_order(ATTEMPT_ID)
        );
        assert_ne!(
            mall_child_buy_order("pay_Q3bXmkf8yH2JD6x1Ns9V_1"),
            mall_child_buy_order("pay_Q3bXmkf8yH2JD6x1Ns9V_2")
        );
        assert_eq!(mall_child_buy_order("pay_1_1"), "cpay_1_1");
        let hashed_parent =
            buy_order_from_attempt_id("pay_merchant_supplied_payment_reference_0001_1");
        for parent in [
            ATTEMPT_ID.to_string(),
            "pay_1_1".to_string(),
            hashed_parent,
            "c".repeat(26),
        ] {
            let child = mall_child_buy_order(&parent);
            assert!(is_valid_buy_order(&child), "{child}");
            assert_ne!(child, parent);
        }
        // `c` + the parent's last 25 characters would equal the parent: hashed instead.
        assert!(mall_child_buy_order(&"c".repeat(26)).starts_with("HS"));
    }

    #[test]
    fn a_mall_account_creates_the_transaction_with_one_store_detail() {
        let router_data = with_account(
            authorize_router_data(enums::Currency::CLP, 1000),
            mall_account(),
        );
        assert_eq!(
            create_body(&router_data),
            format!(
                r#"{{"buy_order":"{ATTEMPT_ID}","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","return_url":"{COMPLETE_URL}","details":[{{"amount":1000,"commerce_code":"{CHILD}","buy_order":"{CHILD_BUY_ORDER}"}}]}}"#
            )
        );
    }

    #[test]
    fn a_mall_authorize_stores_the_store_data_for_refunds_and_syncs() {
        let response: WebpayCreateResponse =
            serde_json::from_str(&format!(r#"{{"token":"{TOKEN}","url":"{PAGE_URL}"}}"#)).unwrap();
        let router_data = RouterData::try_from(ResponseRouterData {
            response,
            data: with_account(
                authorize_router_data(enums::Currency::CLP, 1000),
                mall_account(),
            ),
            http_code: 200,
        })
        .unwrap();
        assert_eq!(
            router_data.status,
            enums::AttemptStatus::AuthenticationPending
        );
        assert_eq!(
            transaction_metadata(&router_data.response),
            Some(mall_stored_metadata())
        );
    }

    #[test]
    fn a_mall_commit_is_approved_by_its_store_detail() {
        let router_data = commit(mall_complete_router_data(), MALL_COMMIT_APPROVED);
        assert_eq!(router_data.status, enums::AttemptStatus::Charged);
        assert_eq!(
            transaction_metadata(&router_data.response),
            Some(serde_json::json!({
                "authorization_code": "1213",
                "payment_type_code": "VN",
                "installments_number": 0,
                "mall_child_commerce_code": CHILD,
                "mall_child_buy_order": CHILD_BUY_ORDER,
            }))
        );
    }

    #[test]
    fn a_rejected_mall_commit_fails_with_its_store_detail_code() {
        let router_data = commit(mall_complete_router_data(), MALL_COMMIT_REJECTED);
        assert_eq!(router_data.status, enums::AttemptStatus::Failure);
        let error = expect_failure(router_data.response);
        assert_eq!(error.code, "-1");
        assert_eq!(
            error.message,
            "Rejected: possible error in the transaction data"
        );
        assert_eq!(error.connector_transaction_id.as_deref(), Some(TOKEN));
    }

    #[test]
    fn a_mall_sync_reads_the_store_detail() {
        let pending = mall_sync(
            enums::AttemptStatus::AuthenticationPending,
            MALL_STATUS_INITIALIZED,
        );
        assert_eq!(pending.status, enums::AttemptStatus::AuthenticationPending);
        assert_eq!(reported(&pending), vec![]);

        let charged = mall_sync(
            enums::AttemptStatus::AuthenticationPending,
            MALL_COMMIT_APPROVED,
        );
        assert_eq!(charged.status, enums::AttemptStatus::Charged);

        let partially = mall_sync(
            enums::AttemptStatus::Charged,
            MALL_STATUS_PARTIALLY_NULLIFIED,
        );
        assert_charged_and_ok(&partially);
        assert_eq!(
            reported(&partially),
            vec![(
                format!("nullified_{ATTEMPT_ID}_400"),
                400,
                enums::RefundStatus::Success,
                false,
                true
            )]
        );
        // The store data stored at authorize survives the sync.
        let metadata = transaction_metadata(&partially.response).unwrap();
        assert_eq!(metadata["mall_child_commerce_code"], CHILD);
        assert_eq!(metadata["mall_child_buy_order"], CHILD_BUY_ORDER);

        let reversed = mall_sync(enums::AttemptStatus::Charged, MALL_STATUS_REVERSED);
        assert_charged_and_ok(&reversed);
        assert_eq!(
            reported(&reversed),
            vec![(
                format!("reversed_{ATTEMPT_ID}"),
                1000,
                enums::RefundStatus::Success,
                true,
                false
            )]
        );
    }

    #[test]
    fn a_mall_refund_sends_the_store_data_stored_on_the_payment() {
        let mut router_data = with_account(
            refund_router_data(enums::Currency::CLP, 400),
            // The account now points at another store: the payment's own store still wins.
            serde_json::json!({ "mall_child_commerce_code": "597055555537" }),
        );
        router_data.request.connector_metadata = Some(serde_json::json!({
            "authorization_code": "1213",
            "payment_type_code": "VN",
            "installments_number": 0,
            "mall_child_commerce_code": CHILD,
            "mall_child_buy_order": CHILD_BUY_ORDER,
        }));
        assert_eq!(
            refund_body(&router_data).unwrap(),
            format!(
                r#"{{"commerce_code":"{CHILD}","buy_order":"{CHILD_BUY_ORDER}","amount":400}}"#
            )
        );
    }

    #[test]
    fn a_mall_refund_without_the_store_data_is_refused() {
        let router_data = with_account(
            refund_router_data(enums::Currency::CLP, 400),
            mall_account(),
        );
        let error = refund_body(&router_data).unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::MissingRequiredField { field_name } if field_name == "mall_child_buy_order"
        ));
    }

    #[test]
    fn a_non_mall_account_keeps_todays_bodies_and_metadata() {
        // Refund: only the amount, with or without the commit's metadata stored.
        let plain = refund_router_data(enums::Currency::CLP, 400);
        assert_eq!(refund_body(&plain).unwrap(), r#"{"amount":400}"#);
        let mut with_commit_metadata = refund_router_data(enums::Currency::CLP, 400);
        with_commit_metadata.request.connector_metadata = Some(serde_json::json!({
            "authorization_code": "1213",
            "payment_type_code": "VN",
            "installments_number": 0,
        }));
        assert_eq!(
            refund_body(&with_commit_metadata).unwrap(),
            r#"{"amount":400}"#
        );
        // Authorize stores nothing; the commit stores the same three keys as before.
        let response: WebpayCreateResponse =
            serde_json::from_str(&format!(r#"{{"token":"{TOKEN}","url":"{PAGE_URL}"}}"#)).unwrap();
        let authorized = RouterData::try_from(ResponseRouterData {
            response,
            data: authorize_router_data(enums::Currency::CLP, 1000),
            http_code: 200,
        })
        .unwrap();
        assert_eq!(transaction_metadata(&authorized.response), None);
        let committed = commit(
            complete_router_data(Some(query_return(&format!("token_ws={TOKEN}")))),
            COMMIT_APPROVED,
        );
        assert_eq!(
            transaction_metadata(&committed.response),
            Some(serde_json::json!({
                "authorization_code": "1213",
                "payment_type_code": "VN",
                "installments_number": 0,
            }))
        );
    }

    // ------------------------------------------------------------------
    // Refunds made outside Hyperswitch, read on the payment sync
    // ------------------------------------------------------------------

    /// Observed on Transbank's integration environment after nullifying 400 of 1000.
    const STATUS_PARTIALLY_NULLIFIED: &str = r#"{"vci":"TSY","amount":1000,"status":"PARTIALLY_NULLIFIED","balance":600,"buy_order":"pay_Q3bXmkf8yH2JD6x1Ns9V_1","session_id":"pay_Q3bXmkf8yH2JD6x1Ns9V","card_detail":{"card_number":"6623"},"accounting_date":"1130","transaction_date":"2026-11-30T21:06:55.215Z","authorization_code":"1213","payment_type_code":"VN","response_code":0,"installments_number":0}"#;

    fn sync_in(
        status: enums::AttemptStatus,
        currency: enums::Currency,
        minor_amount: i64,
        body: &str,
    ) -> PaymentsSyncRouterData {
        let mut data = sync_router_data(status);
        data.request.currency = currency;
        data.request.amount = MinorUnit::new(minor_amount);
        RouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayTransactionResponse>(body).unwrap(),
            data,
            http_code: 200,
        })
        .unwrap()
    }

    /// `(connector_refund_id, amount, status, remaining_balance, cumulative_total)` of every
    /// refund the sync reports.
    fn reported(
        router_data: &PaymentsSyncRouterData,
    ) -> Vec<(String, i64, enums::RefundStatus, bool, bool)> {
        router_data
            .connector_response
            .as_ref()
            .and_then(|connector_response| connector_response.get_reported_activity())
            .map(|activity| {
                assert!(activity.dispute.is_none());
                activity
                    .refunds
                    .iter()
                    .map(|refund| {
                        (
                            refund.connector_refund_id.clone(),
                            refund.amount.get_amount_as_i64(),
                            refund.status,
                            refund.amount_is_remaining_balance,
                            refund.amount_is_cumulative_total,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn assert_charged_and_ok(router_data: &PaymentsSyncRouterData) {
        assert_eq!(router_data.status, enums::AttemptStatus::Charged);
        match router_data.response.as_ref() {
            Ok(PaymentsResponseData::TransactionResponse { resource_id, .. }) => {
                assert_eq!(resource_id.get_connector_transaction_id().unwrap(), TOKEN);
            }
            other => panic!("expected a transaction response, got {other:?}"),
        }
    }

    #[test]
    fn webpay_settled_payments_are_force_synced_for_external_refunds() {
        assert!(common_enums::connector_enums::Connector::Webpay
            .syncs_refunds_and_disputes_on_payment_sync());
    }

    #[test]
    fn a_reversed_charged_payment_reports_one_refund_for_the_remaining_balance() {
        let router_data = sync(enums::AttemptStatus::Charged, STATUS_REVERSED);
        assert_charged_and_ok(&router_data);
        assert_eq!(
            reported(&router_data),
            vec![(
                format!("reversed_{ATTEMPT_ID}"),
                1000,
                enums::RefundStatus::Success,
                true,
                false
            )]
        );
    }

    #[test]
    fn a_nullified_charged_payment_reports_the_refunded_total_with_a_deterministic_id() {
        let partial = sync(enums::AttemptStatus::Charged, STATUS_PARTIALLY_NULLIFIED);
        assert_charged_and_ok(&partial);
        let expected_partial = vec![(
            format!("nullified_{ATTEMPT_ID}_400"),
            400,
            enums::RefundStatus::Success,
            false,
            true,
        )];
        assert_eq!(reported(&partial), expected_partial);
        // The same status read again reports the same id, so the reconciliation dedupes it.
        assert_eq!(
            reported(&sync(
                enums::AttemptStatus::Charged,
                STATUS_PARTIALLY_NULLIFIED
            )),
            expected_partial
        );

        // Nullified in full: a larger total, a new id.
        let full = sync(enums::AttemptStatus::Charged, STATUS_NULLIFIED);
        assert_charged_and_ok(&full);
        assert_eq!(
            reported(&full),
            vec![(
                format!("nullified_{ATTEMPT_ID}_1000"),
                1000,
                enums::RefundStatus::Success,
                false,
                true
            )]
        );

        // NULLIFIED with a balance left reads the same way as PARTIALLY_NULLIFIED.
        let nullified_with_balance = STATUS_NULLIFIED.replace(r#""balance":0"#, r#""balance":600"#);
        assert_eq!(
            reported(&sync(
                enums::AttemptStatus::Charged,
                &nullified_with_balance
            )),
            expected_partial
        );
    }

    #[test]
    fn reported_refund_ids_fit_the_refund_id_column() {
        use hyperswitch_domain_models::connector_activity_reconciliation::deterministic_refund_id;

        // Found live: a token-based id (`ref_webpay_nullified_<64-char token>_400`, 90
        // characters) failed the insert into `refund.refund_id`, which is VARCHAR(64).
        let longest_buy_order = "HS".to_string() + &"Z".repeat(24);
        assert_eq!(longest_buy_order.len(), 26);
        let mut router_data = sync_router_data(enums::AttemptStatus::Charged);
        router_data.connector_request_reference_id = longest_buy_order.clone();
        router_data.request.amount = MinorUnit::new(9_999_999_999_999_999);
        let body = STATUS_PARTIALLY_NULLIFIED
            .replace(r#""amount":1000"#, r#""amount":9999999999999999"#)
            .replace(r#""balance":600"#, r#""balance":0"#);
        let router_data = PaymentsSyncRouterData::try_from(ResponseRouterData {
            response: serde_json::from_str::<WebpayTransactionResponse>(&body).unwrap(),
            data: router_data,
            http_code: 200,
        })
        .unwrap();
        let reversed = sync(enums::AttemptStatus::Charged, STATUS_REVERSED);
        let ids: Vec<String> = reported(&router_data)
            .into_iter()
            .chain(reported(&reversed))
            .map(|(id, ..)| id)
            .collect();
        assert_eq!(
            ids,
            vec![
                format!("nullified_{longest_buy_order}_9999999999999999"),
                format!("reversed_{ATTEMPT_ID}"),
            ]
        );
        for id in ids {
            let refund_id = deterministic_refund_id("webpay", &id);
            assert_eq!(refund_id, format!("ref_webpay_{id}"));
            assert!(refund_id.len() <= 64, "{refund_id}");
            assert!(id.len() <= 128, "{id}");
        }
    }

    #[test]
    fn a_usd_nullification_is_converted_to_minor_units() {
        let body = STATUS_PARTIALLY_NULLIFIED
            .replace(r#""amount":1000"#, r#""amount":10.5"#)
            .replace(r#""balance":600"#, r#""balance":4.25"#);
        let router_data = sync_in(
            enums::AttemptStatus::Charged,
            enums::Currency::USD,
            1050,
            &body,
        );
        assert_charged_and_ok(&router_data);
        assert_eq!(
            reported(&router_data),
            vec![(
                format!("nullified_{ATTEMPT_ID}_625"),
                625,
                enums::RefundStatus::Success,
                false,
                true
            )]
        );
    }

    #[test]
    fn a_nullification_without_a_consistent_balance_reports_nothing() {
        for body in [
            // No balance.
            STATUS_PARTIALLY_NULLIFIED.replace(r#""balance":600,"#, ""),
            // More than the payment.
            STATUS_PARTIALLY_NULLIFIED.replace(r#""balance":600"#, r#""balance":1500"#),
            // Nothing nullified.
            STATUS_PARTIALLY_NULLIFIED.replace(r#""balance":600"#, r#""balance":1000"#),
            // Negative.
            STATUS_PARTIALLY_NULLIFIED.replace(r#""balance":600"#, r#""balance":-1"#),
            // Transbank's amount is not this payment's amount.
            STATUS_PARTIALLY_NULLIFIED.replace(r#""amount":1000"#, r#""amount":2000"#),
        ] {
            let router_data = sync(enums::AttemptStatus::Charged, &body);
            assert_charged_and_ok(&router_data);
            assert_eq!(reported(&router_data), vec![], "{body}");
        }
    }

    #[test]
    fn an_authorized_charged_payment_reports_nothing() {
        let router_data = sync(enums::AttemptStatus::Charged, COMMIT_APPROVED);
        assert_charged_and_ok(&router_data);
        assert_eq!(reported(&router_data), vec![]);
    }

    #[test]
    fn a_status_read_never_downgrades_a_charged_payment() {
        for body in [STATUS_FAILED, STATUS_INITIALIZED, COMMIT_REJECTED] {
            let router_data = sync(enums::AttemptStatus::Charged, body);
            assert_charged_and_ok(&router_data);
            assert_eq!(reported(&router_data), vec![], "{body}");
        }
    }

    #[test]
    fn syncs_of_attempts_not_charged_keep_their_mapping_and_report_nothing() {
        let pending = sync(
            enums::AttemptStatus::AuthenticationPending,
            STATUS_INITIALIZED,
        );
        assert_eq!(pending.status, enums::AttemptStatus::AuthenticationPending);
        assert!(pending.response.is_ok());
        assert_eq!(reported(&pending), vec![]);

        let failed = sync(enums::AttemptStatus::AuthenticationPending, STATUS_FAILED);
        assert_eq!(failed.status, enums::AttemptStatus::Failure);
        assert_eq!(expect_failure(failed.response.clone()).code, "-4");
        assert_eq!(reported(&failed), vec![]);

        for attempt_status in [
            enums::AttemptStatus::AuthenticationPending,
            enums::AttemptStatus::Failure,
        ] {
            let router_data = sync(attempt_status, STATUS_REVERSED);
            assert_eq!(router_data.status, enums::AttemptStatus::Failure);
            assert_eq!(reported(&router_data), vec![]);
        }
    }

    #[test]
    fn a_status_error_never_sets_an_attempt_status() {
        use hyperswitch_interfaces::{api::ConnectorIntegration, types::Response};

        // With no attempt status a non-2xx sync error keeps the attempt as it is in the
        // router, so a charged payment Transbank no longer lets us read (its query window,
        // 404, 422, 5xx) is never marked failed.
        for (status_code, body) in [
            (404, r#"{"error_message":"Transaction not found"}"#),
            (
                422,
                r#"{"error_message":"Invalid value for parameter: token"}"#,
            ),
            (500, r#"{"error_message":"Internal error"}"#),
        ] {
            let error = ConnectorIntegration::<PSync, PaymentsSyncData, PaymentsResponseData>::get_error_response(
                crate::connectors::webpay::Webpay::new(),
                Response {
                    headers: None,
                    response: bytes::Bytes::from(body.to_owned()),
                    status_code,
                },
                None,
            )
            .unwrap();
            assert_eq!(error.attempt_status, None, "{status_code}");
            assert_eq!(error.status_code, status_code);
            assert_eq!(error.code, status_code.to_string());
            assert!(body.contains(&error.message));
        }
    }

    // ------------------------------------------------------------------
    // Refunds
    // ------------------------------------------------------------------

    #[test]
    fn refund_request_sends_the_amount_in_major_units() {
        let router_data = refund_router_data(enums::Currency::CLP, 400);
        let request =
            WebpayRefundRequest::try_from(&WebpayRouterData::from((major("400"), &router_data)))
                .unwrap();
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({ "amount": 400 })
        );
        let usd = refund_router_data(enums::Currency::USD, 125);
        let request =
            WebpayRefundRequest::try_from(&WebpayRouterData::from((major("1.25"), &usd))).unwrap();
        assert_eq!(serde_json::to_string(&request.amount).unwrap(), "1.25");
    }

    #[test]
    fn refund_request_rejects_other_currencies() {
        let router_data = refund_router_data(enums::Currency::EUR, 400);
        let error =
            WebpayRefundRequest::try_from(&WebpayRouterData::from((major("4.00"), &router_data)))
                .unwrap_err();
        assert!(matches!(
            error.current_context(),
            errors::ConnectorError::CurrencyNotSupported { .. }
        ));
    }

    #[test]
    fn a_reversed_refund_succeeds_with_the_refund_id() {
        let router_data = refund(r#"{"type":"REVERSED"}"#);
        let response = router_data.response.unwrap();
        assert_eq!(response.refund_status, enums::RefundStatus::Success);
        assert_eq!(response.connector_refund_id, "ref_wp1");
    }

    #[test]
    fn a_nullified_refund_with_code_0_succeeds_with_its_authorization_code() {
        let router_data = refund(
            // Observed on Transbank's integration environment (partial refund of 400 of 1000).
            r#"{"type":"NULLIFIED","balance":600,"authorization_code":"150994","response_code":0,"authorization_date":"2026-11-30T21:07:43.299Z","nullified_amount":400}"#,
        );
        let response = router_data.response.unwrap();
        assert_eq!(response.refund_status, enums::RefundStatus::Success);
        assert_eq!(response.connector_refund_id, "150994");
    }

    #[test]
    fn a_nullified_refund_with_another_code_fails_with_it() {
        let router_data = refund(
            r#"{"type":"NULLIFIED","authorization_code":"","balance":1000,"nullified_amount":0,"response_code":311}"#,
        );
        let error = router_data.response.unwrap_err();
        assert_eq!(error.code, "311");
        assert_eq!(
            error.message,
            "The refund amount exceeds the transaction balance"
        );
        assert_eq!(error.reason.as_deref(), Some(error.message.as_str()));
        assert_eq!(error.connector_transaction_id.as_deref(), Some(TOKEN));
        assert_eq!(error.attempt_status, None);
    }

    #[test]
    fn an_undocumented_refund_type_stays_pending() {
        let router_data = refund(r#"{"type":"SOMETHING_NEW"}"#);
        let response = router_data.response.unwrap();
        assert_eq!(response.refund_status, enums::RefundStatus::Pending);
        assert_eq!(response.connector_refund_id, "ref_wp1");
    }

    #[test]
    fn refund_codes_have_readable_messages() {
        assert_eq!(
            refund_code_message(16),
            "The transaction cannot be refunded"
        );
        assert_eq!(
            refund_code_message(53),
            "Partial refunds are not allowed for installment sales"
        );
        assert_eq!(
            refund_code_message(284),
            "The refund period of the transaction has expired"
        );
        assert_eq!(
            refund_code_message(310),
            "The transaction was already voided"
        );
        assert_eq!(
            refund_code_message(999),
            "Webpay rejected the refund (response code 999)"
        );
    }

    #[test]
    fn error_body_is_parsed() {
        let error: WebpayErrorResponse = serde_json::from_str(
            r#"{"error_message":"Transaction is unfinished, it is not possible to refund it yet"}"#,
        )
        .unwrap();
        assert_eq!(
            error.error_message,
            "Transaction is unfinished, it is not possible to refund it yet"
        );
    }
}
