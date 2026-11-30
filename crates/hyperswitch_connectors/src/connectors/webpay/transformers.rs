//! Transbank Webpay Plus (REST API v1.2), Chile.
//!
//! Flow: `POST /transactions` creates the transaction and returns a token and the URL of
//! Transbank's hosted page; the buyer is sent there by a form POST carrying `token_ws`, pays,
//! and comes back to `return_url` (Hyperswitch's complete-authorize URL). Only a return that
//! carries `token_ws` alone is confirmed with `PUT /transactions/{token}` (the commit); every
//! other return (buyer abort, timeout, payment form error) ends the payment failed without
//! committing. `GET /transactions/{token}` is the status, `POST /transactions/{token}/refunds`
//! reverses or nullifies. Webpay has no webhooks.

use std::collections::HashMap;

use common_enums::{enums, CallConnectorAction};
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
    utils::{convert_back_amount_to_minor_units, get_unimplemented_payment_method_error_message},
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

#[derive(Debug, Serialize, PartialEq)]
pub struct WebpayCreateRequest {
    pub buy_order: String,
    pub session_id: String,
    pub amount: serde_json::Number,
    pub return_url: String,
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

        Ok(Self {
            buy_order,
            session_id: session_id_from_payment_id(&router_data.payment_id),
            amount: to_webpay_amount(&item.amount)?,
            return_url,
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
        Ok(Self {
            status: enums::AttemptStatus::AuthenticationPending,
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::ConnectorTransactionId(token),
                redirection_data: Box::new(Some(redirect_form)),
                mandate_reference: Box::new(None),
                connector_metadata: None,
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
    Aborted,
    /// Only `TBK_ORDEN_COMPRA` / `TBK_ID_SESION`: the buyer ran out of time on Webpay's page.
    TimedOut,
    /// `token_ws` and `TBK_TOKEN`: the payment form failed and the buyer chose to go back.
    FormError,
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
        (Some(_), Some(_)) => WebpayReturn::FormError,
        (Some(token), None) => WebpayReturn::Commit { token },
        (None, Some(_)) => WebpayReturn::Aborted,
        (None, None) if fields.tbk_orden_compra.is_some() || fields.tbk_id_sesion.is_some() => {
            WebpayReturn::TimedOut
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

/// What the router does with a return to the complete-authorize URL. Returns that Webpay
/// documents as not paid end the attempt failed here, without calling Transbank and never
/// committing; a `token_ws`-only return goes to the commit, and an unrecognised one to a
/// status check that only reads (see `WebpayCompleteAction`).
pub fn redirect_flow_action(
    query: &str,
    payload: Option<&serde_json::Value>,
) -> CallConnectorAction {
    let (error_code, error_message) = match classify_return(Some(query), payload) {
        WebpayReturn::Commit { .. } | WebpayReturn::Unknown => return CallConnectorAction::Trigger,
        WebpayReturn::Aborted => (ABORTED_ERROR_CODE, ABORTED_ERROR_MESSAGE),
        WebpayReturn::TimedOut => (TIMEOUT_ERROR_CODE, TIMEOUT_ERROR_MESSAGE),
        WebpayReturn::FormError => (FORM_ERROR_CODE, FORM_ERROR_MESSAGE),
    };
    CallConnectorAction::StatusUpdate {
        status: enums::AttemptStatus::Failure,
        error_code: Some(error_code.to_string()),
        error_message: Some(error_message.to_string()),
    }
}

/// The call CompleteAuthorize makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebpayCompleteAction {
    /// `PUT /transactions/{token}`.
    Commit { token: String },
    /// `GET /transactions/{token}`: the return did not carry `token_ws` alone, so the
    /// transaction is only read, never committed.
    StatusCheck { token: String },
}

impl WebpayCompleteAction {
    pub fn token(&self) -> &str {
        match self {
            Self::Commit { token } | Self::StatusCheck { token } => token,
        }
    }
}

/// Decides the CompleteAuthorize call. The token to commit is the one created for this
/// attempt; a `token_ws` that is not that token is refused, so a return can never commit
/// another transaction.
pub fn complete_authorize_action(
    router_data: &PaymentsCompleteAuthorizeRouterData,
) -> CustomResult<WebpayCompleteAction, errors::ConnectorError> {
    let stored_token = router_data
        .request
        .connector_transaction_id
        .clone()
        .filter(|token| !token.is_empty())
        .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?;
    match classify_redirect_response(router_data.request.redirect_response.as_ref()) {
        WebpayReturn::Commit { token } if token == stored_token => {
            Ok(WebpayCompleteAction::Commit {
                token: stored_token,
            })
        }
        WebpayReturn::Commit { .. } => Err(report!(errors::ConnectorError::InvalidDataFormat {
            field_name: TOKEN_WS.into(),
        }))
        .attach_printable("token_ws is not the Webpay transaction created for this attempt"),
        WebpayReturn::Aborted
        | WebpayReturn::TimedOut
        | WebpayReturn::FormError
        | WebpayReturn::Unknown => Ok(WebpayCompleteAction::StatusCheck {
            token: stored_token,
        }),
    }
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

/// Body of both the commit and the status.
#[derive(Debug, Deserialize, Serialize)]
pub struct WebpayTransactionResponse {
    pub vci: Option<String>,
    pub amount: Option<serde_json::Number>,
    pub status: WebpayTransactionStatus,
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

    fn failure(response: &WebpayTransactionResponse) -> Self {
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

fn is_charged(status: enums::AttemptStatus) -> bool {
    matches!(
        status,
        enums::AttemptStatus::Charged | enums::AttemptStatus::PartialCharged
    )
}

/// The attempt status a transaction body means.
///
/// A commit is approved only when `response_code` is 0 and `status` is `AUTHORIZED`; anything
/// else fails. A status read also knows the attempt status: a payment Hyperswitch already
/// charged stays charged whatever Transbank reports (a reversal or nullification is one of its
/// refunds, which Hyperswitch tracks on their own).
fn transaction_outcome(
    response: &WebpayTransactionResponse,
    source: WebpayResponseSource,
    current_status: enums::AttemptStatus,
) -> TransactionOutcome {
    let approved = response.response_code == Some(APPROVED_RESPONSE_CODE);
    match (source, response.status) {
        (WebpayResponseSource::Commit, WebpayTransactionStatus::Authorized) if approved => {
            TransactionOutcome::status(enums::AttemptStatus::Charged)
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
            WebpayTransactionStatus::Authorized | WebpayTransactionStatus::Captured,
        ) if approved => TransactionOutcome::status(enums::AttemptStatus::Charged),
        (WebpayResponseSource::Status, WebpayTransactionStatus::Initialized) => {
            TransactionOutcome::status(enums::AttemptStatus::AuthenticationPending)
        }
        (WebpayResponseSource::Status, WebpayTransactionStatus::Unknown) => {
            TransactionOutcome::status(current_status)
        }
        (WebpayResponseSource::Status, _) => TransactionOutcome::failure(response),
    }
}

fn transaction_router_response(
    response: &WebpayTransactionResponse,
    source: WebpayResponseSource,
    current_status: enums::AttemptStatus,
    token: String,
    http_code: u16,
) -> (
    enums::AttemptStatus,
    Result<PaymentsResponseData, ErrorResponse>,
) {
    let outcome = transaction_outcome(response, source, current_status);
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
                serde_json::json!({
                    "authorization_code": response.authorization_code,
                    "payment_type_code": response.payment_type_code,
                    "installments_number": response.installments_number,
                })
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
        let source = match action {
            WebpayCompleteAction::Commit { .. } => WebpayResponseSource::Commit,
            WebpayCompleteAction::StatusCheck { .. } => WebpayResponseSource::Status,
        };
        let (status, response) = transaction_router_response(
            &item.response,
            source,
            item.data.status,
            action.token().to_string(),
            item.http_code,
        );
        Ok(Self {
            status,
            response,
            ..item.data
        })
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
        let activity = reported_activity(
            &item.response,
            &item.data.connector_request_reference_id,
            item.data.status,
            item.data.request.amount,
            item.data.request.currency,
        );
        let (status, response) = transaction_router_response(
            &item.response,
            WebpayResponseSource::Status,
            item.data.status,
            token,
            item.http_code,
        );
        let mut router_data = Self {
            status,
            response,
            ..item.data
        };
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
    response: &WebpayTransactionResponse,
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
    response: &WebpayTransactionResponse,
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

#[derive(Debug, Serialize, PartialEq)]
pub struct WebpayRefundRequest {
    pub amount: serde_json::Number,
}

impl<F> TryFrom<&WebpayRouterData<&RefundsRouterData<F>>> for WebpayRefundRequest {
    type Error = error_stack::Report<errors::ConnectorError>;

    fn try_from(item: &WebpayRouterData<&RefundsRouterData<F>>) -> Result<Self, Self::Error> {
        validate_currency(item.router_data.request.currency)?;
        Ok(Self {
            amount: to_webpay_amount(&item.amount)?,
        })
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
                None | Some(APPROVED_RESPONSE_CODE) => Ok(RefundsResponseData {
                    connector_refund_id: item
                        .response
                        .authorization_code
                        .clone()
                        .filter(|code| !code.is_empty())
                        .unwrap_or(refund_id),
                    refund_status: enums::RefundStatus::Success,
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

    /// `CallConnectorAction` has no `Debug`: compare through this projection instead.
    fn describe(action: CallConnectorAction) -> String {
        match action {
            CallConnectorAction::Trigger => "trigger".to_string(),
            CallConnectorAction::StatusUpdate {
                status,
                error_code,
                error_message,
            } => format!("status_update {status:?} {error_code:?} {error_message:?}"),
            _ => "other".to_string(),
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
            let router_data = authorize_router_data(currency, minor_amount);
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
        let router_data = authorize_router_data(enums::Currency::USD, 1050);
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
        assert_eq!(
            describe(redirect_flow_action(&format!("token_ws={TOKEN}"), None)),
            "trigger"
        );
    }

    #[test]
    fn a_buyer_abort_fails_without_calling_webpay() {
        let query = format!("TBK_TOKEN={TOKEN}&TBK_ORDEN_COMPRA={ATTEMPT_ID}&TBK_ID_SESION=pay_1");
        assert_eq!(classify_return(Some(&query), None), WebpayReturn::Aborted);
        let form = serde_json::json!({
            "TBK_TOKEN": TOKEN,
            "TBK_ORDEN_COMPRA": ATTEMPT_ID,
            "TBK_ID_SESION": "pay_1",
        });
        assert_eq!(classify_return(None, Some(&form)), WebpayReturn::Aborted);
        assert_eq!(
            describe(redirect_flow_action("", Some(&form))),
            describe(CallConnectorAction::StatusUpdate {
                status: enums::AttemptStatus::Failure,
                error_code: Some("TBK_ABORTED".to_string()),
                error_message: Some(ABORTED_ERROR_MESSAGE.to_string()),
            })
        );
    }

    #[test]
    fn a_timeout_fails_without_calling_webpay() {
        let query = format!("TBK_ORDEN_COMPRA={ATTEMPT_ID}&TBK_ID_SESION=pay_1");
        assert_eq!(classify_return(Some(&query), None), WebpayReturn::TimedOut);
        assert_eq!(
            describe(redirect_flow_action(&query, None)),
            describe(CallConnectorAction::StatusUpdate {
                status: enums::AttemptStatus::Failure,
                error_code: Some("TBK_TIMEOUT".to_string()),
                error_message: Some(TIMEOUT_ERROR_MESSAGE.to_string()),
            })
        );
    }

    #[test]
    fn a_form_error_with_token_ws_and_tbk_token_is_never_committed() {
        // One parameter in the query string, the other in the body: both are read.
        let form = serde_json::json!({ "TBK_TOKEN": TOKEN });
        assert_eq!(
            classify_return(Some(&format!("token_ws={TOKEN}")), Some(&form)),
            WebpayReturn::FormError
        );
        assert_eq!(
            describe(redirect_flow_action(
                &format!("token_ws={TOKEN}"),
                Some(&form)
            )),
            describe(CallConnectorAction::StatusUpdate {
                status: enums::AttemptStatus::Failure,
                error_code: Some("TBK_FORM_ERROR".to_string()),
                error_message: Some(FORM_ERROR_MESSAGE.to_string()),
            })
        );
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
        assert_eq!(describe(redirect_flow_action("", None)), "trigger");
        assert_eq!(
            complete_authorize_action(&complete_router_data(Some(query_return("")))).unwrap(),
            WebpayCompleteAction::StatusCheck {
                token: TOKEN.to_string()
            }
        );
        assert_eq!(
            complete_authorize_action(&complete_router_data(None)).unwrap(),
            WebpayCompleteAction::StatusCheck {
                token: TOKEN.to_string()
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
            assert_eq!(
                complete_authorize_action(&complete_router_data(Some(query_return(&not_paid))))
                    .unwrap(),
                WebpayCompleteAction::StatusCheck {
                    token: TOKEN.to_string()
                },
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

        for body in [STATUS_REVERSED, STATUS_PARTIALLY_NULLIFIED] {
            for attempt_status in [
                enums::AttemptStatus::AuthenticationPending,
                enums::AttemptStatus::Failure,
            ] {
                let router_data = sync(attempt_status, body);
                assert_eq!(router_data.status, enums::AttemptStatus::Failure, "{body}");
                assert_eq!(reported(&router_data), vec![], "{body}");
            }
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
