pub mod transformers;

use std::sync::LazyLock;

use api_models::webhooks::IncomingWebhookEvent;
use common_enums::{enums, CallConnectorAction, PaymentAction};
use common_utils::{
    errors::CustomResult,
    ext_traits::{ByteSliceExt, BytesExt},
    request::{Method, Request, RequestBuilder, RequestContent},
    types::{AmountConvertor, StringMajorUnit, StringMajorUnitForConnector},
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    connector_endpoints::NaveParams,
    router_data::{AccessToken, ErrorResponse, RouterData},
    router_flow_types::{
        access_token_auth::AccessTokenAuth,
        payments::{
            Authorize, Capture, CompleteAuthorize, PSync, PaymentMethodToken, Session,
            SetupMandate, Void,
        },
        refunds::{Execute, RSync},
    },
    router_request_types::{
        AccessTokenRequestData, CompleteAuthorizeData, PaymentMethodTokenizationData,
        PaymentsAuthorizeData, PaymentsCancelData, PaymentsCaptureData, PaymentsSessionData,
        PaymentsSyncData, RefundsData, SetupMandateRequestData,
    },
    router_response_types::{
        ConnectorInfo, PaymentMethodDetails, PaymentsResponseData, RefundsResponseData,
        SupportedPaymentMethods, SupportedPaymentMethodsExt,
    },
    types::{
        PaymentsAuthorizeRouterData, PaymentsCancelRouterData, PaymentsSyncRouterData,
        RefreshTokenRouterData, RefundSyncRouterData, RefundsRouterData,
    },
};
use hyperswitch_interfaces::{
    api::{
        self, ConnectorCommon, ConnectorCommonExt, ConnectorIntegration, ConnectorRedirectResponse,
        ConnectorSpecifications, ConnectorValidation,
    },
    configs::Connectors,
    errors,
    events::connector_api_logs::ConnectorEvent,
    types::{
        PaymentsAuthorizeType, PaymentsSyncType, PaymentsVoidType, RefreshTokenType,
        RefundExecuteType, RefundSyncType, Response,
    },
    webhooks::{IncomingWebhook, IncomingWebhookRequestDetails, WebhookContext},
};
use hyperswitch_masking::{Mask, Maskable, PeekInterface};
use transformers as nave;

use crate::{constants::headers, types::ResponseRouterData, utils};

#[derive(Clone)]
pub struct Nave {
    amount_converter: &'static (dyn AmountConvertor<Output = StringMajorUnit> + Sync),
}

impl Nave {
    pub fn new() -> &'static Self {
        &Self {
            amount_converter: &StringMajorUnitForConnector,
        }
    }
}

impl api::Payment for Nave {}
impl api::PaymentSession for Nave {}
impl api::ConnectorAccessToken for Nave {}
impl api::MandateSetup for Nave {}
impl api::PaymentAuthorize for Nave {}
impl api::PaymentsCompleteAuthorize for Nave {}
impl api::PaymentSync for Nave {}
impl api::PaymentCapture for Nave {}
impl api::PaymentVoid for Nave {}
impl api::PaymentToken for Nave {}
impl api::Refund for Nave {}
impl api::RefundExecute for Nave {}
impl api::RefundSync for Nave {}

impl<Flow, Request, Response> ConnectorCommonExt<Flow, Request, Response> for Nave
where
    Self: ConnectorIntegration<Flow, Request, Response>,
{
    fn build_headers(
        &self,
        req: &RouterData<Flow, Request, Response>,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let access_token = req
            .access_token
            .as_ref()
            .ok_or(errors::ConnectorError::FailedToObtainAuthType)?;
        Ok(vec![
            (
                headers::CONTENT_TYPE.to_string(),
                self.common_get_content_type().to_string().into(),
            ),
            (
                headers::AUTHORIZATION.to_string(),
                format!("Bearer {}", access_token.token.peek()).into_masked(),
            ),
        ])
    }
}

impl ConnectorCommon for Nave {
    fn id(&self) -> &'static str {
        "nave"
    }

    fn get_currency_unit(&self) -> api::CurrencyUnit {
        api::CurrencyUnit::Base
    }

    fn common_get_content_type(&self) -> &'static str {
        mime::APPLICATION_JSON.essence_str()
    }

    fn base_url<'a>(&self, connectors: &'a Connectors) -> &'a str {
        // Every flow resolves its host per request from the MCA `test_mode` (see `api_url`);
        // this is the production host.
        connectors.nave.base_url.as_ref()
    }

    fn build_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        match res
            .response
            .parse_struct::<nave::NaveErrorResponse>("NaveErrorResponse")
        {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                Ok(response.into_error_response(res.status_code))
            }
            Err(_) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code
                    }))
                });
                utils::handle_json_response_deserialization_failure(res, "nave")
            }
        }
    }
}

impl ConnectorValidation for Nave {
    /// Always `Ok`: a charge whose creation was never answered has no Nave id, and is looked up
    /// by its external reference (see `nave::NaveSyncTarget`).
    fn validate_psync_reference_id(
        &self,
        _data: &PaymentsSyncData,
        _is_three_ds: bool,
        _status: enums::AttemptStatus,
        _connector_meta_data: Option<common_utils::pii::SecretSerdeValue>,
    ) -> CustomResult<(), errors::ConnectorError> {
        Ok(())
    }
}

fn configured_url(url: &str) -> CustomResult<&str, errors::ConnectorError> {
    let url = url.trim_end_matches('/');
    if url.is_empty() {
        Err(errors::ConnectorError::InvalidConnectorConfig {
            config: "nave.* (the URL of this environment is empty)",
        }
        .into())
    } else {
        Ok(url)
    }
}

/// Payments API of this request: the sandbox when the MCA is in test mode, production otherwise
/// (an unset flag is production, so a live account is never sent to the sandbox). Nave documents
/// a sandbox host of its own for everything about a Nave Point charge.
fn api_url(
    urls: &NaveParams,
    test_mode: Option<bool>,
    is_point: bool,
) -> CustomResult<&str, errors::ConnectorError> {
    configured_url(match (test_mode, is_point) {
        (Some(true), true) => &urls.sandbox_point_base_url,
        (Some(true), false) => &urls.sandbox_base_url,
        _ => &urls.base_url,
    })
}

fn payment_url(base_url: &str, payment_id: &str) -> String {
    format!("{base_url}/payments/{}", urlencoding::encode(payment_id))
}

fn payment_request_url(base_url: &str, payment_request_id: &str) -> String {
    format!(
        "{base_url}/payment_requests/{}",
        urlencoding::encode(payment_request_id)
    )
}

// ============================================================================
// Session / tokenization / mandates / capture / complete authorize: not supported
// ============================================================================

impl ConnectorIntegration<Session, PaymentsSessionData, PaymentsResponseData> for Nave {}

impl ConnectorIntegration<PaymentMethodToken, PaymentMethodTokenizationData, PaymentsResponseData>
    for Nave
{
}

impl ConnectorIntegration<SetupMandate, SetupMandateRequestData, PaymentsResponseData> for Nave {
    fn build_request(
        &self,
        _req: &RouterData<SetupMandate, SetupMandateRequestData, PaymentsResponseData>,
        _connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Err(
            errors::ConnectorError::NotImplemented("Setup Mandate flow for Nave".to_string())
                .into(),
        )
    }
}

impl ConnectorIntegration<Capture, PaymentsCaptureData, PaymentsResponseData> for Nave {}

impl ConnectorIntegration<CompleteAuthorize, CompleteAuthorizeData, PaymentsResponseData> for Nave {}

// ============================================================================
// Access token: POST {auth}/security-ms/api/security/auth0/b2b/m2msPrivate. A new token
// invalidates the previous one before its expiry, and Nave caches it on its side, so it is asked
// for on every use (`Connector::issues_single_use_access_tokens`), as Nave recommends.
// ============================================================================

impl ConnectorIntegration<AccessTokenAuth, AccessTokenRequestData, AccessToken> for Nave {
    fn get_headers(
        &self,
        _req: &RefreshTokenRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        Ok(vec![(
            headers::CONTENT_TYPE.to_string(),
            self.common_get_content_type().to_string().into(),
        )])
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &RefreshTokenRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let auth_base_url = configured_url(if req.test_mode == Some(true) {
            &connectors.nave.sandbox_auth_base_url
        } else {
            &connectors.nave.auth_base_url
        })?;
        Ok(format!("{auth_base_url}{}", nave::ACCESS_TOKEN_PATH))
    }

    fn get_request_body(
        &self,
        req: &RefreshTokenRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = nave::NaveAccessTokenRequest::try_from(&req.connector_auth_type)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &RefreshTokenRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&RefreshTokenType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(RefreshTokenType::get_headers(self, req, connectors)?)
                .set_body(RefreshTokenType::get_request_body(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &RefreshTokenRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<RefreshTokenRouterData, errors::ConnectorError> {
        let response: nave::NaveAccessTokenResponse = res
            .response
            .parse_struct("NaveAccessTokenResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        RouterData::try_from(ResponseRouterData {
            response,
            data: data.clone(),
            http_code: res.status_code,
        })
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

// ============================================================================
// Authorize. A card is charged at once (POST /payments). Checkout, QR and Nave Point create a
// payment request (POST /payment_requests/...) the customer pays later.
// ============================================================================

impl ConnectorIntegration<Authorize, PaymentsAuthorizeData, PaymentsResponseData> for Nave {
    fn get_headers(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let charge = nave::NaveCharge::try_from(req)?;
        let base_url = api_url(&connectors.nave, req.test_mode, charge.is_point())?;
        Ok(format!("{base_url}{}", charge.path()))
    }

    fn get_request_body(
        &self,
        req: &PaymentsAuthorizeRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.currency,
        )?;
        let connector_router_data = nave::NaveRouterData::from((amount, req));
        let connector_req = nave::NaveAuthorizeRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsAuthorizeType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(PaymentsAuthorizeType::get_headers(self, req, connectors)?)
                .set_body(PaymentsAuthorizeType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsAuthorizeRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsAuthorizeRouterData, errors::ConnectorError> {
        match nave::NaveCharge::try_from(data)? {
            nave::NaveCharge::Card => {
                let response: nave::NavePayment = res
                    .response
                    .parse_struct("NavePayment")
                    .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                Ok(nave::card_payment_response(
                    &response,
                    data.clone(),
                    res.status_code,
                ))
            }
            nave::NaveCharge::PaymentRequest(kind) => {
                let response: nave::NaveCreatedPaymentRequest = res
                    .response
                    .parse_struct("NaveCreatedPaymentRequest")
                    .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                nave::created_payment_request_response(response, kind, data.clone())
            }
        }
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let mut error = self.build_error_response(res, event_builder)?;
        // The same charge is still being processed: its outcome is not known yet.
        if error.code == nave::LOCK_IN_PROGRESS_CODE {
            error.attempt_status = Some(enums::AttemptStatus::Pending);
        }
        Ok(error)
    }
}

impl ConnectorRedirectResponse for Nave {
    fn get_flow_type(
        &self,
        _query_params: &str,
        _json_payload: Option<serde_json::Value>,
        action: PaymentAction,
    ) -> CustomResult<CallConnectorAction, errors::ConnectorError> {
        // Whatever the return URL carries, only a read from Nave decides the payment.
        match action {
            PaymentAction::PSync
            | PaymentAction::CompleteAuthorize
            | PaymentAction::PaymentAuthenticateCompleteAuthorize => {
                Ok(CallConnectorAction::Trigger)
            }
        }
    }
}

// ============================================================================
// PSync: the payment once Nave has one, its payment request before that, or the external
// reference when the creation was never answered.
// ============================================================================

impl ConnectorIntegration<PSync, PaymentsSyncData, PaymentsResponseData> for Nave {
    fn get_headers(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let is_point = nave::is_point_attempt(req.request.connector_meta.as_ref());
        let base_url = api_url(&connectors.nave, req.test_mode, is_point)?;
        Ok(match nave::NaveSyncTarget::from(req) {
            nave::NaveSyncTarget::Payment(payment_id) => payment_url(base_url, &payment_id),
            nave::NaveSyncTarget::PaymentRequest(id) => payment_request_url(base_url, &id),
            nave::NaveSyncTarget::ExternalReference(reference) => {
                let account = nave::NaveAccountConfig::try_from(&req.connector_meta_data)?;
                format!(
                    "{base_url}/payments/external_payment_id/{}?pos_id={}",
                    urlencoding::encode(&reference),
                    urlencoding::encode(&account.pos_id)
                )
            }
        })
    }

    fn build_request(
        &self,
        req: &PaymentsSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Get)
                .url(&PaymentsSyncType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(PaymentsSyncType::get_headers(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsSyncRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsSyncRouterData, errors::ConnectorError> {
        let response = match nave::NaveSyncTarget::from(data) {
            nave::NaveSyncTarget::Payment(_) => res
                .response
                .parse_struct("NavePayment")
                .map(|payment| nave::NaveSyncResponse::Payment(Box::new(payment))),
            nave::NaveSyncTarget::PaymentRequest(_) => res
                .response
                .parse_struct("NavePaymentRequest")
                .map(nave::NaveSyncResponse::PaymentRequest),
            nave::NaveSyncTarget::ExternalReference(_) => res
                .response
                .parse_struct("NavePaymentList")
                .map(nave::NaveSyncResponse::Payments),
        }
        .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        RouterData::try_from(ResponseRouterData {
            response,
            data: data.clone(),
            http_code: res.status_code,
        })
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

// ============================================================================
// Void: DELETE /payment_requests/{id}, for a payment request nobody paid yet.
// ============================================================================

impl ConnectorIntegration<Void, PaymentsCancelData, PaymentsResponseData> for Nave {
    fn get_headers(
        &self,
        req: &PaymentsCancelRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsCancelRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let is_point = nave::is_point_attempt(req.request.connector_meta.as_ref());
        let base_url = api_url(&connectors.nave, req.test_mode, is_point)?;
        Ok(payment_request_url(
            base_url,
            nave::cancellable_payment_request_id(req)?,
        ))
    }

    fn get_request_body(
        &self,
        _req: &PaymentsCancelRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        Ok(RequestContent::Json(Box::new(
            nave::NaveCancelRequest::default(),
        )))
    }

    fn build_request(
        &self,
        req: &PaymentsCancelRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Delete)
                .url(&PaymentsVoidType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(PaymentsVoidType::get_headers(self, req, connectors)?)
                .set_body(PaymentsVoidType::get_request_body(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsCancelRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsCancelRouterData, errors::ConnectorError> {
        // A 2xx is the cancellation; the body only repeats it in words.
        let response = serde_json::json!({
            "body": res.response.escape_ascii().to_string(),
            "status_code": res.status_code,
        });
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        Ok(nave::cancelled_payment_request_response(data.clone()))
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let mut error = self.build_error_response(res, event_builder)?;
        // Already disabled, or unknown to Nave: nobody can pay it. Any other refusal leaves the
        // payment waiting (see `refused_void_keeps_waiting` in the router).
        error.attempt_status = nave::attempt_status_after_refused_cancel(&error.code);
        Ok(error)
    }
}

// ============================================================================
// Refund: POST /payments/{payment_id}/refunds. Nave picks a cancellation or a refund by itself.
// ============================================================================

impl ConnectorIntegration<Execute, RefundsData, RefundsResponseData> for Nave {
    fn get_headers(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let mut headers = self.build_headers(req, connectors)?;
        headers.push((
            nave::IDEMPOTENCY_KEY_HEADER.to_string(),
            nave::refund_idempotency_key(&req.request.refund_id).into(),
        ));
        Ok(headers)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let is_point = nave::is_point_attempt(req.request.connector_metadata.as_ref());
        let base_url = api_url(&connectors.nave, req.test_mode, is_point)?;
        let payment_id = nave::refundable_payment_id(req)?;
        Ok(format!("{}/refunds", payment_url(base_url, &payment_id)))
    }

    fn get_request_body(
        &self,
        req: &RefundsRouterData<Execute>,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = utils::convert_amount(
            self.amount_converter,
            req.request.minor_refund_amount,
            req.request.currency,
        )?;
        let connector_router_data = nave::NaveRouterData::from((amount, req));
        let connector_req = nave::NaveRefundRequest::from(&connector_router_data);
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&RefundExecuteType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(RefundExecuteType::get_headers(self, req, connectors)?)
                .set_body(RefundExecuteType::get_request_body(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &RefundsRouterData<Execute>,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<RefundsRouterData<Execute>, errors::ConnectorError> {
        let response: nave::NavePayment = res
            .response
            .parse_struct("NavePayment")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        Ok(nave::executed_refund_response(
            &response,
            data.clone(),
            res.status_code,
        ))
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let error = self.build_error_response(res, event_builder)?;
        Ok(nave::keep_uncertain_refund_pending(error))
    }
}

// ============================================================================
// Refund sync: the refund is one of the transactions of its payment (GET /payments/{id}).
// ============================================================================

impl ConnectorIntegration<RSync, RefundsData, RefundsResponseData> for Nave {
    fn get_headers(
        &self,
        req: &RefundSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &RefundSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let is_point = nave::is_point_attempt(req.request.connector_metadata.as_ref());
        let base_url = api_url(&connectors.nave, req.test_mode, is_point)?;
        Ok(payment_url(base_url, &nave::refundable_payment_id(req)?))
    }

    fn build_request(
        &self,
        req: &RefundSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        // Without Nave's transaction id there is no way to tell this refund from another one of
        // the same amount: nothing is asked and the router keeps the status it has. The payment
        // sync reports the refund, and the reconciliation links it.
        if nave::stored_refund_transaction_id(&req.request).is_none() {
            return Ok(None);
        }
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Get)
                .url(&RefundSyncType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(RefundSyncType::get_headers(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &RefundSyncRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<RefundSyncRouterData, errors::ConnectorError> {
        let response: nave::NavePayment = res
            .response
            .parse_struct("NavePayment")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        nave::synced_refund_response(&response, data.clone())
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

// ============================================================================
// Incoming webhooks. Nave notifies every change of a payment, chargebacks included, and the
// cancellation of a payment request. A notification carries ids and never the status of a payment.
// ============================================================================

fn webhook_body(
    request: &IncomingWebhookRequestDetails<'_>,
) -> CustomResult<nave::NaveWebhookBody, errors::ConnectorError> {
    request
        .body
        .parse_struct("NaveWebhookBody")
        .change_context(errors::ConnectorError::WebhookBodyDecodingFailed)
}

#[async_trait::async_trait]
impl IncomingWebhook for Nave {
    /// Always `false`: the body has no status, so it can never be taken as the state of the
    /// payment (`true` would make core read it as a sync response). Core then reads the payment
    /// from Nave with the merchant's credentials; a forged notification can at worst cause one
    /// extra read. The URLs in the body are never called.
    async fn verify_webhook_source(
        &self,
        _request: &IncomingWebhookRequestDetails<'_>,
        _merchant_id: &common_utils::id_type::MerchantId,
        _connector_webhook_details: Option<common_utils::pii::SecretSerdeValue>,
        _connector_account_details: common_utils::crypto::Encryptable<
            hyperswitch_masking::Secret<serde_json::Value>,
        >,
        _connector_name: &str,
    ) -> CustomResult<bool, errors::ConnectorError> {
        Ok(false)
    }

    /// The attempt is found by the external reference sent to Nave, which is its attempt id: the
    /// notification of a payment carries the payment id, never the id of its payment request.
    fn get_webhook_object_reference_id(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<api_models::webhooks::ObjectReferenceId, errors::ConnectorError> {
        let reference = webhook_body(request)
            .change_context(errors::ConnectorError::WebhookReferenceIdNotFound)?
            .external_reference()
            .ok_or(errors::ConnectorError::WebhookReferenceIdNotFound)?;
        Ok(api_models::webhooks::ObjectReferenceId::PaymentId(
            api_models::payments::PaymentIdType::PaymentAttemptId(reference),
        ))
    }

    fn get_webhook_event_type(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
        _context: Option<&WebhookContext>,
    ) -> CustomResult<IncomingWebhookEvent, errors::ConnectorError> {
        webhook_body(request).change_context(errors::ConnectorError::WebhookEventTypeNotFound)?;
        Ok(IncomingWebhookEvent::PaymentIntentProcessing)
    }

    fn get_webhook_resource_object(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<Box<dyn hyperswitch_masking::ErasedMaskSerialize>, errors::ConnectorError>
    {
        Ok(Box::new(webhook_body(request).change_context(
            errors::ConnectorError::WebhookResourceObjectNotFound,
        )?))
    }
}

// ============================================================================
// Connector specifications
// ============================================================================

static NAVE_SUPPORTED_PAYMENT_METHODS: LazyLock<SupportedPaymentMethods> = LazyLock::new(|| {
    let supported_capture_methods = vec![
        enums::CaptureMethod::Automatic,
        enums::CaptureMethod::SequentialAutomatic,
    ];
    // Nave also takes Naranja, which has no `CardNetwork`.
    let supported_card_networks = vec![
        common_enums::CardNetwork::Visa,
        common_enums::CardNetwork::Mastercard,
        common_enums::CardNetwork::AmericanExpress,
    ];
    let mut supported_payment_methods = SupportedPaymentMethods::new();
    for card_type in [
        enums::PaymentMethodType::Credit,
        enums::PaymentMethodType::Debit,
    ] {
        supported_payment_methods.add(
            enums::PaymentMethod::Card,
            card_type,
            PaymentMethodDetails {
                mandates: enums::FeatureStatus::NotSupported,
                refunds: enums::FeatureStatus::Supported,
                supported_capture_methods: supported_capture_methods.clone(),
                specific_features: Some(
                    api_models::feature_matrix::PaymentMethodSpecificFeatures::Card(
                        api_models::feature_matrix::CardSpecificFeatures {
                            three_ds: common_enums::FeatureStatus::NotSupported,
                            no_three_ds: common_enums::FeatureStatus::Supported,
                            supported_card_networks: supported_card_networks.clone(),
                        },
                    ),
                ),
            },
        );
    }
    supported_payment_methods.add(
        enums::PaymentMethod::Wallet,
        enums::PaymentMethodType::Nave,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods,
            specific_features: None,
        },
    );
    supported_payment_methods
});

static NAVE_CONNECTOR_INFO: ConnectorInfo = ConnectorInfo {
    display_name: "Nave",
    description: "Nave Negocios (Banco Galicia, Argentina): cards, hosted checkout, interoperable QR and Nave Point terminals, in ARS.",
    connector_type: enums::HyperswitchConnectorCategory::PaymentGateway,
    integration_status: enums::ConnectorIntegrationStatus::Sandbox,
};

static NAVE_SUPPORTED_WEBHOOK_FLOWS: [enums::EventClass; 1] = [enums::EventClass::Payments];

impl ConnectorSpecifications for Nave {
    fn get_connector_about(&self) -> Option<&'static ConnectorInfo> {
        Some(&NAVE_CONNECTOR_INFO)
    }

    fn get_supported_payment_methods(&self) -> Option<&'static SupportedPaymentMethods> {
        Some(&*NAVE_SUPPORTED_PAYMENT_METHODS)
    }

    fn get_supported_webhook_flows(&self) -> Option<&'static [enums::EventClass]> {
        Some(&NAVE_SUPPORTED_WEBHOOK_FLOWS)
    }

    /// Always the attempt id: it is the external reference of the charge at Nave, and the
    /// notifications find the attempt by it. The "payment id as connector request id" flag is
    /// ignored on purpose, because it would send them to no attempt.
    #[cfg(feature = "v1")]
    fn generate_connector_request_reference_id(
        &self,
        _payment_intent: &hyperswitch_domain_models::payments::PaymentIntent,
        payment_attempt: &hyperswitch_domain_models::payments::payment_attempt::PaymentAttempt,
        _is_config_enabled_to_send_payment_id_as_connector_request_id: bool,
    ) -> String {
        payment_attempt.attempt_id.clone()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn urls() -> NaveParams {
        NaveParams {
            base_url: "https://api.example/integrations/".to_string(),
            auth_base_url: "https://auth.example".to_string(),
            sandbox_base_url: "https://sandbox.example/integrations".to_string(),
            sandbox_auth_base_url: "https://sandbox-auth.example".to_string(),
            sandbox_point_base_url: "https://sandbox-point.example/integrations".to_string(),
        }
    }

    #[test]
    fn only_an_explicit_test_mode_uses_the_sandbox() {
        let urls = urls();
        for test_mode in [None, Some(false)] {
            for is_point in [false, true] {
                assert_eq!(
                    api_url(&urls, test_mode, is_point).unwrap(),
                    "https://api.example/integrations"
                );
            }
        }
        assert_eq!(
            api_url(&urls, Some(true), false).unwrap(),
            "https://sandbox.example/integrations"
        );
        assert_eq!(
            api_url(&urls, Some(true), true).unwrap(),
            "https://sandbox-point.example/integrations"
        );
    }

    #[test]
    fn a_missing_sandbox_never_falls_back_to_production() {
        let urls = NaveParams {
            sandbox_base_url: String::new(),
            ..urls()
        };
        assert!(api_url(&urls, Some(true), false).is_err());
    }

    #[test]
    fn ids_are_escaped_in_the_path() {
        assert_eq!(
            payment_url("https://api.example", "../refunds?x=1"),
            "https://api.example/payments/..%2Frefunds%3Fx%3D1"
        );
        assert_eq!(
            payment_request_url("https://api.example", "a/b"),
            "https://api.example/payment_requests/a%2Fb"
        );
    }
}
