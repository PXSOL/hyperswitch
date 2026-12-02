pub mod transformers;

use std::sync::LazyLock;

use api_models::webhooks::IncomingWebhookEvent;
use common_enums::{enums, CallConnectorAction, PaymentAction};
use common_utils::{
    errors::CustomResult,
    ext_traits::BytesExt,
    request::{Method, Request, RequestBuilder, RequestContent},
    types::{AmountConvertor, StringMajorUnit, StringMajorUnitForConnector},
};
use error_stack::{report, ResultExt};
use hyperswitch_domain_models::{
    router_data::{AccessToken, ConnectorAuthType, ErrorResponse, RouterData},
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
        PaymentsAuthorizeRouterData, PaymentsCompleteAuthorizeRouterData, PaymentsSyncRouterData,
        RefundsRouterData,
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
        PaymentsAuthorizeType, PaymentsCompleteAuthorizeType, PaymentsSyncType, RefundExecuteType,
        Response,
    },
    webhooks::{IncomingWebhook, IncomingWebhookRequestDetails, WebhookContext},
};
use hyperswitch_masking::{Mask, Maskable, PeekInterface};
use transformers as webpay;

use crate::{constants::headers, types::ResponseRouterData, utils};

#[derive(Clone)]
pub struct Webpay {
    amount_converter: &'static (dyn AmountConvertor<Output = StringMajorUnit> + Sync),
}

impl Webpay {
    pub fn new() -> &'static Self {
        &Self {
            amount_converter: &StringMajorUnitForConnector,
        }
    }
}

impl api::Payment for Webpay {}
impl api::PaymentSession for Webpay {}
impl api::ConnectorAccessToken for Webpay {}
impl api::MandateSetup for Webpay {}
impl api::PaymentAuthorize for Webpay {}
impl api::PaymentsCompleteAuthorize for Webpay {}
impl api::PaymentSync for Webpay {}
impl api::PaymentCapture for Webpay {}
impl api::PaymentVoid for Webpay {}
impl api::PaymentToken for Webpay {}
impl api::Refund for Webpay {}
impl api::RefundExecute for Webpay {}
impl api::RefundSync for Webpay {}

impl<Flow, Request, Response> ConnectorCommonExt<Flow, Request, Response> for Webpay
where
    Self: ConnectorIntegration<Flow, Request, Response>,
{
    fn build_headers(
        &self,
        req: &RouterData<Flow, Request, Response>,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let mut headers = vec![(
            headers::CONTENT_TYPE.to_string(),
            self.common_get_content_type().to_string().into(),
        )];
        headers.extend(self.get_auth_header(&req.connector_auth_type)?);
        Ok(headers)
    }
}

impl ConnectorCommon for Webpay {
    fn id(&self) -> &'static str {
        "webpay"
    }

    fn get_currency_unit(&self) -> api::CurrencyUnit {
        api::CurrencyUnit::Base
    }

    fn common_get_content_type(&self) -> &'static str {
        mime::APPLICATION_JSON.essence_str()
    }

    fn base_url<'a>(&self, connectors: &'a Connectors) -> &'a str {
        // Every flow resolves its host per request from the MCA `test_mode` (see
        // `get_webpay_base_url`); this is the production host.
        connectors.webpay.base_url.as_ref()
    }

    fn get_auth_header(
        &self,
        auth_type: &ConnectorAuthType,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let auth = webpay::WebpayAuthType::try_from(auth_type)?;
        Ok(vec![
            (
                webpay::API_KEY_ID_HEADER.to_string(),
                auth.commerce_code.peek().to_owned().into(),
            ),
            (
                webpay::API_KEY_SECRET_HEADER.to_string(),
                auth.api_key_secret.peek().to_owned().into_masked(),
            ),
        ])
    }

    fn build_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        // Transbank's errors only carry a message (`{"error_message": "..."}`), so the HTTP
        // status is the code.
        match res
            .response
            .parse_struct::<webpay::WebpayErrorResponse>("WebpayErrorResponse")
        {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: res.status_code.to_string(),
                    message: response.error_message.clone(),
                    reason: Some(response.error_message),
                    // Left to the router: a failed status read keeps the attempt as it is.
                    attempt_status: None,
                    connector_transaction_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                    connector_response_reference_id: None,
                })
            }
            Err(_) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code
                    }))
                });
                utils::handle_json_response_deserialization_failure(res, "webpay")
            }
        }
    }
}

impl ConnectorValidation for Webpay {}

/// Host for this request: Transbank's integration environment when the MCA is in test mode,
/// production otherwise (an unset flag is production, so a live account is never sent to the
/// integration host).
fn get_webpay_base_url(
    connectors: &Connectors,
    test_mode: Option<bool>,
) -> CustomResult<&str, errors::ConnectorError> {
    match webpay::WebpayEnvironment::from_test_mode(test_mode) {
        webpay::WebpayEnvironment::Production => Ok(connectors.webpay.base_url.as_str()),
        webpay::WebpayEnvironment::Integration => {
            let secondary_base_url = connectors.webpay.secondary_base_url.as_str();
            if secondary_base_url.is_empty() {
                Err(errors::ConnectorError::InvalidConnectorConfig {
                    config: "webpay.secondary_base_url (required when test_mode is enabled)",
                }
                .into())
            } else {
                Ok(secondary_base_url)
            }
        }
    }
}

fn transactions_url(
    connectors: &Connectors,
    test_mode: Option<bool>,
) -> CustomResult<String, errors::ConnectorError> {
    let base_url = get_webpay_base_url(connectors, test_mode)?;
    Ok(format!(
        "{}{}",
        base_url.trim_end_matches('/'),
        webpay::TRANSACTIONS_PATH
    ))
}

fn transaction_url(
    connectors: &Connectors,
    test_mode: Option<bool>,
    token: &str,
) -> CustomResult<String, errors::ConnectorError> {
    Ok(format!(
        "{}/{}",
        transactions_url(connectors, test_mode)?,
        urlencoding::encode(token)
    ))
}

// ============================================================================
// Session / tokenization / access token / mandates / capture / void: not supported
// ============================================================================

impl ConnectorIntegration<Session, PaymentsSessionData, PaymentsResponseData> for Webpay {}

impl ConnectorIntegration<PaymentMethodToken, PaymentMethodTokenizationData, PaymentsResponseData>
    for Webpay
{
}

impl ConnectorIntegration<AccessTokenAuth, AccessTokenRequestData, AccessToken> for Webpay {}

impl ConnectorIntegration<SetupMandate, SetupMandateRequestData, PaymentsResponseData> for Webpay {
    fn build_request(
        &self,
        _req: &RouterData<SetupMandate, SetupMandateRequestData, PaymentsResponseData>,
        _connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Err(
            errors::ConnectorError::NotImplemented("Setup Mandate flow for Webpay".to_string())
                .into(),
        )
    }
}

impl ConnectorIntegration<Capture, PaymentsCaptureData, PaymentsResponseData> for Webpay {}

impl ConnectorIntegration<Void, PaymentsCancelData, PaymentsResponseData> for Webpay {}

// ============================================================================
// Authorize: POST /transactions. The buyer is then sent to Transbank's page by a form POST
// with `token_ws`; the token is the connector transaction id.
// ============================================================================

impl ConnectorIntegration<Authorize, PaymentsAuthorizeData, PaymentsResponseData> for Webpay {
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
        transactions_url(connectors, req.test_mode)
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
        let connector_router_data = webpay::WebpayRouterData::from((amount, req));
        let connector_req = webpay::WebpayCreateRequest::try_from(&connector_router_data)?;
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
        let response: webpay::WebpayCreateResponse = res
            .response
            .parse_struct("WebpayCreateResponse")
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
// CompleteAuthorize: the buyer is back at the complete-authorize URL. A return with only
// `token_ws` commits (PUT /transactions/{token}); any other return, and any return to an attempt
// whose commit had no known result, only reads the status (GET), so it is never committed.
// Nothing here fails an attempt Transbank may have charged: an error or a body without an
// outcome leaves it pending for a status read.
// ============================================================================

impl ConnectorIntegration<CompleteAuthorize, CompleteAuthorizeData, PaymentsResponseData>
    for Webpay
{
    fn get_headers(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let action = webpay::complete_authorize_action(req)?;
        transaction_url(connectors, req.test_mode, action.token())
    }

    fn get_request_body(
        &self,
        _req: &PaymentsCompleteAuthorizeRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        // The commit has no fields; the token is in the URL.
        Ok(RequestContent::Json(Box::new(serde_json::json!({}))))
    }

    fn build_request(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let url = PaymentsCompleteAuthorizeType::get_url(self, req, connectors)?;
        let headers = PaymentsCompleteAuthorizeType::get_headers(self, req, connectors)?;
        let request = match webpay::complete_authorize_action(req)? {
            webpay::WebpayCompleteAction::Commit { .. } => RequestBuilder::new()
                .method(Method::Put)
                .url(&url)
                .attach_default_headers()
                .headers(headers)
                .set_body(PaymentsCompleteAuthorizeType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
            webpay::WebpayCompleteAction::StatusCheck { .. } => RequestBuilder::new()
                .method(Method::Get)
                .url(&url)
                .attach_default_headers()
                .headers(headers)
                .build(),
        };
        Ok(Some(request))
    }

    fn handle_response(
        &self,
        data: &PaymentsCompleteAuthorizeRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsCompleteAuthorizeRouterData, errors::ConnectorError> {
        let parsed: CustomResult<webpay::WebpayTransactionResponse, _> =
            res.response.parse_struct("WebpayTransactionResponse");
        let response = match (parsed, webpay::complete_authorize_action(data)?) {
            (Ok(response), _) => response,
            // A 2xx commit may have charged whatever its body says: no outcome, so pending.
            (Err(error), webpay::WebpayCompleteAction::Commit { .. }) => {
                router_env::logger::warn!(?error, "webpay: unreadable commit body");
                webpay::WebpayTransactionResponse::default()
            }
            (Err(error), webpay::WebpayCompleteAction::StatusCheck { .. }) => {
                return Err(error)
                    .change_context(errors::ConnectorError::ResponseDeserializationFailed)
            }
        };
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
        let mut error = self.build_error_response(res, event_builder)?;
        // The router fails a CompleteAuthorize error that carries no attempt status.
        if !webpay::is_aborted_commit(&error) {
            error.attempt_status = Some(enums::AttemptStatus::Pending);
        }
        Ok(error)
    }
}

impl ConnectorRedirectResponse for Webpay {
    fn get_flow_type(
        &self,
        _query_params: &str,
        _json_payload: Option<serde_json::Value>,
        action: PaymentAction,
    ) -> CustomResult<CallConnectorAction, errors::ConnectorError> {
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
// PSync: GET /transactions/{token} (Transbank keeps it queryable for 7 days)
// ============================================================================

impl ConnectorIntegration<PSync, PaymentsSyncData, PaymentsResponseData> for Webpay {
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
        let token = req
            .request
            .connector_transaction_id
            .get_connector_transaction_id()
            .change_context(errors::ConnectorError::MissingConnectorTransactionID)?;
        transaction_url(connectors, req.test_mode, &token)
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
        let response: webpay::WebpayTransactionResponse = res
            .response
            .parse_struct("WebpayTransactionResponse")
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
// Refund: POST /transactions/{token}/refunds. Transbank answers synchronously (REVERSED or
// NULLIFIED).
// ============================================================================

impl ConnectorIntegration<Execute, RefundsData, RefundsResponseData> for Webpay {
    fn get_headers(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!(
            "{}/refunds",
            transaction_url(
                connectors,
                req.test_mode,
                &req.request.connector_transaction_id
            )?
        ))
    }

    fn get_request_body(
        &self,
        req: &RefundsRouterData<Execute>,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let refund_amount = utils::convert_amount(
            self.amount_converter,
            req.request.minor_refund_amount,
            req.request.currency,
        )?;
        let connector_router_data = webpay::WebpayRouterData::from((refund_amount, req));
        let connector_req = webpay::WebpayRefundRequest::try_from(&connector_router_data)?;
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
        let response: webpay::WebpayRefundResponse = res
            .response
            .parse_struct("WebpayRefundResponse")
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

// Refund sync: Webpay has no refund status endpoint and its refunds are synchronous, so there
// is nothing to ask. Without a request the router keeps the refund status it stored when the
// refund was executed.
impl ConnectorIntegration<RSync, RefundsData, RefundsResponseData> for Webpay {}

// ============================================================================
// Incoming webhooks: Webpay sends none; status comes from the commit and the payment sync.
// ============================================================================

#[async_trait::async_trait]
impl IncomingWebhook for Webpay {
    fn get_webhook_object_reference_id(
        &self,
        _request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<api_models::webhooks::ObjectReferenceId, errors::ConnectorError> {
        Err(report!(errors::ConnectorError::WebhooksNotImplemented))
    }

    fn get_webhook_event_type(
        &self,
        _request: &IncomingWebhookRequestDetails<'_>,
        _context: Option<&WebhookContext>,
    ) -> CustomResult<IncomingWebhookEvent, errors::ConnectorError> {
        Err(report!(errors::ConnectorError::WebhooksNotImplemented))
    }

    fn get_webhook_resource_object(
        &self,
        _request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<Box<dyn hyperswitch_masking::ErasedMaskSerialize>, errors::ConnectorError>
    {
        Err(report!(errors::ConnectorError::WebhooksNotImplemented))
    }
}

// ============================================================================
// Connector specifications
// ============================================================================

static WEBPAY_SUPPORTED_PAYMENT_METHODS: LazyLock<SupportedPaymentMethods> = LazyLock::new(|| {
    // Hosted page only (the buyer types the card on Transbank's page), captured
    // automatically. There are no card networks or 3DS toggle here: Hyperswitch never sees
    // card data and Transbank authenticates on its own page.
    let mut supported_payment_methods = SupportedPaymentMethods::new();
    supported_payment_methods.add(
        enums::PaymentMethod::CardRedirect,
        enums::PaymentMethodType::CardRedirect,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            // Load-bearing: `validate_for_valid_refunds` reads it, and with `NotSupported`
            // every refund would be rejected before reaching the connector.
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: vec![
                enums::CaptureMethod::Automatic,
                enums::CaptureMethod::SequentialAutomatic,
            ],
            specific_features: None,
        },
    );
    supported_payment_methods
});

static WEBPAY_CONNECTOR_INFO: ConnectorInfo = ConnectorInfo {
    display_name: "Webpay",
    description: "Transbank Webpay Plus (Chile): hosted page where the buyer pays with a credit, debit or prepaid card. CLP and USD.",
    connector_type: enums::HyperswitchConnectorCategory::PaymentGateway,
    integration_status: enums::ConnectorIntegrationStatus::Sandbox,
};

static WEBPAY_SUPPORTED_WEBHOOK_FLOWS: [enums::EventClass; 0] = [];

impl ConnectorSpecifications for Webpay {
    fn get_connector_about(&self) -> Option<&'static ConnectorInfo> {
        Some(&WEBPAY_CONNECTOR_INFO)
    }

    fn get_supported_payment_methods(&self) -> Option<&'static SupportedPaymentMethods> {
        Some(&*WEBPAY_SUPPORTED_PAYMENT_METHODS)
    }

    fn get_supported_webhook_flows(&self) -> Option<&'static [enums::EventClass]> {
        Some(&WEBPAY_SUPPORTED_WEBHOOK_FLOWS)
    }

    /// The `buy_order` sent to Transbank (at most 26 characters of a fixed set, unique per
    /// commerce) is derived from the attempt id, see `buy_order_from_attempt_id`. The "payment
    /// id as connector request id" flag is ignored on purpose: a payment can have several
    /// attempts and each needs its own `buy_order`.
    #[cfg(feature = "v1")]
    fn generate_connector_request_reference_id(
        &self,
        _payment_intent: &hyperswitch_domain_models::payments::PaymentIntent,
        payment_attempt: &hyperswitch_domain_models::payments::payment_attempt::PaymentAttempt,
        _is_config_enabled_to_send_payment_id_as_connector_request_id: bool,
    ) -> String {
        webpay::buy_order_from_attempt_id(&payment_attempt.attempt_id)
    }
}
