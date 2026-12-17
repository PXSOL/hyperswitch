pub mod transformers;
use std::{fmt::Write, sync::LazyLock};

use api_models::merchant_connector_webhook_management::{Scope, ScopeIdentifier};
use base64::Engine;
use common_enums::{enums, CallConnectorAction, PaymentAction};
use common_utils::{
    consts,
    errors::CustomResult,
    ext_traits::ByteSliceExt,
    request::{Method, Request, RequestBuilder, RequestContent},
    types::{
        AmountConvertor, MinorUnit, StringMajorUnit, StringMajorUnitForConnector, StringMinorUnit,
        StringMinorUnitForConnector,
    },
};
use error_stack::ResultExt;
use hyperswitch_domain_models::{
    payment_method_data::{PaymentMethodData, WalletData},
    router_data::{AccessToken, ConnectorAuthType, ErrorResponse, RouterData},
    router_flow_types::{
        access_token_auth::AccessTokenAuth,
        merchant_connector_webhook_management::{
            ConnectorWebhookGenerateSecret, ConnectorWebhookRegister,
        },
        payments::{
            Authorize, Capture, ExtendAuthorization, IncrementalAuthorization, PSync,
            PaymentMethodToken, PostSessionTokens, SdkSessionUpdate, Session, SetupMandate, Void,
        },
        refunds::{Execute, RSync},
        unified_authentication_service::PostAuthenticate,
        CompleteAuthorize, CreateOrder, PreAuthenticate, VerifyWebhookSource,
    },
    router_request_types::{
        merchant_connector_webhook_management::{
            ConnectorWebhookGenerateSecretRequest, ConnectorWebhookRegisterRequest,
        },
        AccessTokenRequestData, CompleteAuthorizeData, CreateOrderRequestData,
        PaymentMethodTokenizationData, PaymentsAuthorizeData, PaymentsCancelData,
        PaymentsCaptureData, PaymentsExtendAuthorizationData, PaymentsIncrementalAuthorizationData,
        PaymentsPostAuthenticateData, PaymentsPostSessionTokensData, PaymentsPreAuthenticateData,
        PaymentsSessionData, PaymentsSyncData, RefundsData, ResponseId,
        SdkPaymentsSessionUpdateData, SetupMandateRequestData, VerifyWebhookSourceRequestData,
    },
    router_response_types::{
        merchant_connector_webhook_management::{
            ConnectorWebhookGenerateSecretResponse, ConnectorWebhookRegisterResponse,
        },
        ConnectorInfo, PaymentMethodDetails, PaymentsResponseData, RefundsResponseData,
        SupportedPaymentMethods, SupportedPaymentMethodsExt, VerifyWebhookSourceResponseData,
    },
    types::{
        ConnectorWebhookRegisterRouterData, CreateOrderRouterData, PaymentsAuthorizeRouterData,
        PaymentsCancelRouterData, PaymentsCaptureRouterData, PaymentsCompleteAuthorizeRouterData,
        PaymentsExtendAuthorizationRouterData, PaymentsIncrementalAuthorizationRouterData,
        PaymentsPostAuthenticateRouterData, PaymentsPostSessionTokensRouterData,
        PaymentsPreAuthenticateRouterData, PaymentsSessionRouterData, PaymentsSyncRouterData,
        RefreshTokenRouterData, RefundSyncRouterData, RefundsRouterData,
        SdkSessionUpdateRouterData, SetupMandateRouterData, VerifyWebhookSourceRouterData,
    },
};
#[cfg(feature = "payouts")]
use hyperswitch_domain_models::{
    router_flow_types::payouts::{PoCreate, PoFulfill, PoSync},
    router_response_types::PayoutsResponseData,
    types::{PayoutsData, PayoutsRouterData},
};
#[cfg(feature = "payouts")]
use hyperswitch_interfaces::types::{PayoutFulfillType, PayoutSyncType};
use hyperswitch_interfaces::{
    api::{
        self, ConnectorCommon, ConnectorCommonExt, ConnectorIntegration, ConnectorRedirectResponse,
        ConnectorSpecifications, ConnectorValidation, GenerateConnectorWebhookSecret,
        PaymentIncrementalAuthorization, WebhookGenerateSecret, WebhookRegister,
    },
    configs::Connectors,
    consts::{NO_ERROR_CODE, NO_ERROR_MESSAGE},
    disputes, errors,
    events::connector_api_logs::ConnectorEvent,
    types::{
        ConnectorWebhookRegisterType, CreateOrderType, ExtendedAuthorizationType,
        IncrementalAuthorizationType, PaymentsAuthorizeType, PaymentsCaptureType,
        PaymentsCompleteAuthorizeType, PaymentsPostAuthenticateType, PaymentsPostSessionTokensType,
        PaymentsPreAuthenticateType, PaymentsSessionType, PaymentsSyncType, PaymentsVoidType,
        RefreshTokenType, RefundExecuteType, RefundSyncType, Response, SdkSessionUpdateType,
        SetupMandateType, VerifyWebhookSourceType,
    },
    webhooks::{IncomingWebhook, IncomingWebhookRequestDetails, WebhookContext},
};
use hyperswitch_masking::{ExposeInterface, Mask, Maskable, PeekInterface, Secret};
#[cfg(feature = "payouts")]
use router_env::{instrument, tracing};
use transformers::{
    self as paypal, auth_headers, PaypalAuthResponse, PaypalIncrementalAuthResponse, PaypalMeta,
    PaypalWebhookEventType,
};

use crate::{
    constants::headers,
    types::ResponseRouterData,
    utils::{
        self as connector_utils, to_connector_meta, ConnectorErrorType, ConnectorErrorTypeMapping,
        ForeignTryFrom, PaymentsAuthorizeRequestData, PaymentsCompleteAuthorizeRequestData,
        RefundsRequestData,
    },
};

#[derive(Clone)]
pub struct Paypal {
    amount_converter: &'static (dyn AmountConvertor<Output = StringMajorUnit> + Sync),
    amount_converter_webhooks: &'static (dyn AmountConvertor<Output = StringMinorUnit> + Sync),
}

impl Paypal {
    pub fn new() -> &'static Self {
        &Self {
            amount_converter: &StringMajorUnitForConnector,
            amount_converter_webhooks: &StringMinorUnitForConnector,
        }
    }
}

impl api::Payment for Paypal {}
impl api::PaymentSession for Paypal {}
impl api::PaymentToken for Paypal {}
impl api::ConnectorAccessToken for Paypal {}
impl api::MandateSetup for Paypal {}
impl api::PaymentAuthorize for Paypal {}
impl api::PaymentsCompleteAuthorize for Paypal {}
impl api::PaymentSync for Paypal {}
impl api::PaymentCapture for Paypal {}
impl api::PaymentVoid for Paypal {}
impl api::Refund for Paypal {}
impl api::RefundExecute for Paypal {}
impl api::RefundSync for Paypal {}
impl api::ConnectorVerifyWebhookSource for Paypal {}
impl api::PaymentPostSessionTokens for Paypal {}
impl api::PaymentSessionUpdate for Paypal {}
impl api::PaymentExtendAuthorization for Paypal {}
impl api::PaymentsCreateOrder for Paypal {}
impl api::PaymentsPreAuthenticate for Paypal {}

impl api::Payouts for Paypal {}
#[cfg(feature = "payouts")]
impl api::PayoutCreate for Paypal {}
#[cfg(feature = "payouts")]
impl api::PayoutFulfill for Paypal {}
#[cfg(feature = "payouts")]
impl api::PayoutSync for Paypal {}

impl Paypal {
    fn get_client_metadata_id_header(
        metadata: Option<&api_models::payments::ConnectorMetadata>,
    ) -> Option<(String, Maskable<String>)> {
        metadata
            .and_then(|metadata| metadata.paypal.as_ref())
            .and_then(|paypal| paypal.paypal_client_metadata_id.as_ref())
            .map(|metadata_id| {
                (
                    auth_headers::PAYPAL_CLIENT_METADATA_ID.to_string(),
                    metadata_id.peek().clone().into_masked(),
                )
            })
    }

    pub fn get_order_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        //Handled error response separately for Orders as the end point is different for Orders - (Authorize) and Payments - (Capture, void, refund, rsync).
        //Error response have different fields for Orders and Payments.
        if res.response.is_empty() {
            return Ok(ErrorResponse {
                status_code: res.status_code,
                code: NO_ERROR_CODE.to_string(),
                message: NO_ERROR_MESSAGE.to_string(),
                reason: None,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            });
        }

        let response: Result<
            paypal::PaypalOrderErrorResponse,
            error_stack::Report<common_utils::errors::ParsingError>,
        > = res.response.parse_struct("Paypal ErrorResponse");

        match response {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);

                let error_reason = response.details.clone().map(|order_errors| {
                    order_errors
                        .iter()
                        .map(|error| {
                            let mut reason = format!("description - {}", error.description);
                            if let Some(value) = &error.value {
                                reason.push_str(&format!(", value - {value}"));
                            }
                            if let Some(field) = error
                                .field
                                .as_ref()
                                .and_then(|field| field.split('/').next_back())
                            {
                                reason.push_str(&format!(", field - {field}"));
                            }
                            reason.push(';');
                            reason
                        })
                        .collect::<String>()
                });
                let errors_list = response.details.unwrap_or_default();
                let option_error_code_message =
                    connector_utils::get_error_code_error_message_based_on_priority(
                        self.clone(),
                        errors_list
                            .into_iter()
                            .map(|errors| errors.into())
                            .collect(),
                    );
                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: option_error_code_message
                        .clone()
                        .map(|error_code_message| error_code_message.error_code)
                        .unwrap_or(NO_ERROR_CODE.to_string()),
                    message: option_error_code_message
                        .map(|error_code_message| error_code_message.error_message)
                        .unwrap_or(NO_ERROR_MESSAGE.to_string()),
                    reason: error_reason.or(Some(response.message)),
                    attempt_status: None,
                    connector_transaction_id: response.debug_id,
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                })
            }
            Err(error_msg) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code,
                    }))
                });
                router_env::logger::error!(deserialization_error =? error_msg);
                connector_utils::handle_json_response_deserialization_failure(res, "paypal")
            }
        }
    }
}

impl<Flow, Request, Response> ConnectorCommonExt<Flow, Request, Response> for Paypal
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
            .clone()
            .ok_or(errors::ConnectorError::FailedToObtainAuthType)?;
        let key = &req.connector_request_reference_id;
        let auth = paypal::PaypalAuthType::try_from(&req.connector_auth_type)?;
        let mut headers = vec![
            (
                headers::CONTENT_TYPE.to_string(),
                self.get_content_type().to_string().into(),
            ),
            (
                headers::AUTHORIZATION.to_string(),
                format!("Bearer {}", access_token.token.peek()).into_masked(),
            ),
            (
                auth_headers::PREFER.to_string(),
                "return=representation".to_string().into(),
            ),
            (
                auth_headers::PAYPAL_REQUEST_ID.to_string(),
                key.to_string().into_masked(),
            ),
        ];
        if let Ok(paypal::PaypalConnectorCredentials::PartnerIntegration(credentials)) =
            auth.get_credentials()
        {
            let auth_assertion_header =
                construct_auth_assertion_header(&credentials.payer_id, &credentials.client_id);
            headers.extend(vec![
                (
                    auth_headers::PAYPAL_AUTH_ASSERTION.to_string(),
                    auth_assertion_header.to_string().into_masked(),
                ),
                (
                    auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID.to_string(),
                    auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE
                        .to_string()
                        .into(),
                ),
            ])
        } else {
            headers.extend(vec![(
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID.to_string(),
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE
                    .to_string()
                    .into(),
            )])
        }
        Ok(headers)
    }
}

fn construct_auth_assertion_header(
    payer_id: &Secret<String>,
    client_id: &Secret<String>,
) -> String {
    let algorithm = consts::BASE64_ENGINE
        .encode("{\"alg\":\"none\"}")
        .to_string();
    let merchant_credentials = format!(
        "{{\"iss\":\"{}\",\"payer_id\":\"{}\"}}",
        client_id.clone().expose(),
        payer_id.clone().expose()
    );
    let encoded_credentials = consts::BASE64_ENGINE
        .encode(merchant_credentials)
        .to_string();
    format!("{algorithm}.{encoded_credentials}.")
}

impl ConnectorCommon for Paypal {
    fn id(&self) -> &'static str {
        "paypal"
    }

    fn get_currency_unit(&self) -> api::CurrencyUnit {
        api::CurrencyUnit::Base
    }

    fn common_get_content_type(&self) -> &'static str {
        "application/json"
    }

    fn base_url<'a>(&self, connectors: &'a Connectors) -> &'a str {
        connectors.paypal.base_url.as_ref()
    }

    fn get_auth_header(
        &self,
        auth_type: &ConnectorAuthType,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let auth = paypal::PaypalAuthType::try_from(auth_type)?;
        let credentials = auth.get_credentials()?;

        Ok(vec![(
            headers::AUTHORIZATION.to_string(),
            credentials.get_client_secret().into_masked(),
        )])
    }

    fn build_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        if res.response.is_empty() {
            return Ok(ErrorResponse {
                status_code: res.status_code,
                code: NO_ERROR_CODE.to_string(),
                message: NO_ERROR_MESSAGE.to_string(),
                reason: None,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            });
        }

        let response: Result<
            paypal::PaypalPaymentErrorResponse,
            error_stack::Report<common_utils::errors::ParsingError>,
        > = res.response.parse_struct("Paypal ErrorResponse");

        match response {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);

                let error_reason = response
                    .details
                    .clone()
                    .map(|error_details| {
                        error_details
                            .iter()
                            .try_fold(String::new(), |mut acc, error| {
                                if let Some(description) = &error.description {
                                    write!(acc, "description - {description} ;")
                                        .change_context(
                                            errors::ConnectorError::ResponseDeserializationFailed,
                                        )
                                        .attach_printable("Failed to concatenate error details")
                                        .map(|_| acc)
                                } else {
                                    Ok(acc)
                                }
                            })
                    })
                    .transpose()?;
                let reason = match error_reason {
                    Some(err_reason) => err_reason
                        .is_empty()
                        .then(|| response.message.to_owned())
                        .or(Some(err_reason)),
                    None => Some(response.message.to_owned()),
                };
                let errors_list = response.details.unwrap_or_default();
                let option_error_code_message =
                    connector_utils::get_error_code_error_message_based_on_priority(
                        self.clone(),
                        errors_list
                            .into_iter()
                            .map(|errors| errors.into())
                            .collect(),
                    );

                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: option_error_code_message
                        .clone()
                        .map(|error_code_message| error_code_message.error_code)
                        .unwrap_or(NO_ERROR_CODE.to_string()),
                    message: option_error_code_message
                        .map(|error_code_message| error_code_message.error_message)
                        .unwrap_or(NO_ERROR_MESSAGE.to_string()),
                    reason,
                    attempt_status: None,
                    connector_transaction_id: response.debug_id,
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                })
            }
            Err(error_msg) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code,
                    }))
                });
                router_env::logger::error!(deserialization_error =? error_msg);
                connector_utils::handle_json_response_deserialization_failure(res, "paypal")
            }
        }
    }
}

impl ConnectorValidation for Paypal {}

impl ConnectorIntegration<PaymentMethodToken, PaymentMethodTokenizationData, PaymentsResponseData>
    for Paypal
{
}

impl ConnectorIntegration<Session, PaymentsSessionData, PaymentsResponseData> for Paypal {
    fn get_url(
        &self,
        _req: &PaymentsSessionRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!("{}v1/oauth2/token", self.base_url(connectors)))
    }

    fn get_content_type(&self) -> &'static str {
        "application/x-www-form-urlencoded"
    }

    fn get_headers(
        &self,
        req: &PaymentsSessionRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let auth = paypal::PaypalAuthType::try_from(&req.connector_auth_type)?;
        let credentials = auth.get_credentials()?;
        let auth_val = credentials.generate_authorization_value();

        Ok(vec![
            (
                headers::CONTENT_TYPE.to_string(),
                PaymentsSessionType::get_content_type(self)
                    .to_string()
                    .into(),
            ),
            (headers::AUTHORIZATION.to_string(), auth_val.into_masked()),
        ])
    }

    fn get_request_body(
        &self,
        req: &PaymentsSessionRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paypal::PaypalAuthUpdateRequest::try_from(req)?;

        Ok(RequestContent::FormUrlEncoded(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsSessionRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let req = Some(
            RequestBuilder::new()
                .method(Method::Post)
                .headers(PaymentsSessionType::get_headers(self, req, connectors)?)
                .url(&PaymentsSessionType::get_url(self, req, connectors)?)
                .set_body(PaymentsSessionType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        );

        Ok(req)
    }

    fn handle_response(
        &self,
        data: &PaymentsSessionRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsSessionRouterData, errors::ConnectorError>
    where
        PaymentsResponseData: Clone,
    {
        let response: paypal::PaypalAuthUpdateResponse = res
            .response
            .parse_struct("Paypal PaypalAuthUpdateResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);

        ForeignTryFrom::foreign_try_from((
            crate::types::PaymentsSessionResponseRouterData {
                response,
                data: data.clone(),
                http_code: res.status_code,
            },
            data.clone(),
        ))
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        if res.response.is_empty() {
            return Ok(ErrorResponse {
                status_code: res.status_code,
                code: NO_ERROR_CODE.to_string(),
                message: NO_ERROR_MESSAGE.to_string(),
                reason: None,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            });
        }

        let response: Result<
            paypal::PaypalAccessTokenErrorResponse,
            error_stack::Report<common_utils::errors::ParsingError>,
        > = res.response.parse_struct("Paypal AccessTokenErrorResponse");

        match response {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);

                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: response.error.clone(),
                    message: response.error.clone(),
                    reason: Some(response.error_description),
                    attempt_status: None,
                    connector_transaction_id: None,
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                })
            }
            Err(error_msg) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code,
                    }))
                });
                router_env::logger::error!(deserialization_error =? error_msg);
                connector_utils::handle_json_response_deserialization_failure(res, "paypal")
            }
        }
    }
}

impl ConnectorIntegration<AccessTokenAuth, AccessTokenRequestData, AccessToken> for Paypal {
    fn get_url(
        &self,
        _req: &RefreshTokenRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!("{}v1/oauth2/token", self.base_url(connectors)))
    }
    fn get_content_type(&self) -> &'static str {
        "application/x-www-form-urlencoded"
    }
    fn get_headers(
        &self,
        req: &RefreshTokenRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let auth = paypal::PaypalAuthType::try_from(&req.connector_auth_type)?;
        let credentials = auth.get_credentials()?;
        let auth_val = credentials.generate_authorization_value();

        Ok(vec![
            (
                headers::CONTENT_TYPE.to_string(),
                RefreshTokenType::get_content_type(self).to_string().into(),
            ),
            (headers::AUTHORIZATION.to_string(), auth_val.into_masked()),
            (
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID.to_string(),
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE
                    .to_string()
                    .into(),
            ),
        ])
    }
    fn get_request_body(
        &self,
        req: &RefreshTokenRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paypal::PaypalAuthUpdateRequest::try_from(req)?;

        Ok(RequestContent::FormUrlEncoded(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &RefreshTokenRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let req = Some(
            RequestBuilder::new()
                .method(Method::Post)
                .headers(RefreshTokenType::get_headers(self, req, connectors)?)
                .url(&RefreshTokenType::get_url(self, req, connectors)?)
                .set_body(RefreshTokenType::get_request_body(self, req, connectors)?)
                .build(),
        );

        Ok(req)
    }

    fn handle_response(
        &self,
        data: &RefreshTokenRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<RefreshTokenRouterData, errors::ConnectorError> {
        let response: paypal::PaypalAuthUpdateResponse = res
            .response
            .parse_struct("Paypal PaypalAuthUpdateResponse")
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
        if res.response.is_empty() {
            return Ok(ErrorResponse {
                status_code: res.status_code,
                code: NO_ERROR_CODE.to_string(),
                message: NO_ERROR_MESSAGE.to_string(),
                reason: None,
                attempt_status: None,
                connector_transaction_id: None,
                connector_response_reference_id: None,
                network_advice_code: None,
                network_decline_code: None,
                network_error_message: None,
                connector_metadata: None,
            });
        }

        let response: Result<
            paypal::PaypalAccessTokenErrorResponse,
            error_stack::Report<common_utils::errors::ParsingError>,
        > = res.response.parse_struct("Paypal AccessTokenErrorResponse");

        match response {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);

                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: response.error.clone(),
                    message: response.error.clone(),
                    reason: Some(response.error_description),
                    attempt_status: None,
                    connector_transaction_id: None,
                    connector_response_reference_id: None,
                    network_advice_code: None,
                    network_decline_code: None,
                    network_error_message: None,
                    connector_metadata: None,
                })
            }
            Err(error_msg) => {
                event_builder.map(|event| {
                    event.set_error(serde_json::json!({
                        "error": res.response.escape_ascii().to_string(),
                        "status_code": res.status_code,
                    }))
                });
                router_env::logger::error!(deserialization_error =? error_msg);
                connector_utils::handle_json_response_deserialization_failure(res, "paypal")
            }
        }
    }
}

#[cfg(feature = "payouts")]
impl ConnectorIntegration<PoFulfill, PayoutsData, PayoutsResponseData> for Paypal {
    fn get_url(
        &self,
        _req: &PayoutsRouterData<PoFulfill>,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!("{}v1/payments/payouts", self.base_url(connectors)))
    }

    fn get_headers(
        &self,
        req: &PayoutsRouterData<PoFulfill>,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_request_body(
        &self,
        req: &PayoutsRouterData<PoFulfill>,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.destination_currency,
        )?;
        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount, None, None, None, req))?;
        let connector_req = paypal::PaypalFulfillRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PayoutsRouterData<PoFulfill>,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let request = RequestBuilder::new()
            .method(Method::Post)
            .url(&PayoutFulfillType::get_url(self, req, connectors)?)
            .attach_default_headers()
            .headers(PayoutFulfillType::get_headers(self, req, connectors)?)
            .set_body(PayoutFulfillType::get_request_body(self, req, connectors)?)
            .build();

        Ok(Some(request))
    }

    #[instrument(skip_all)]
    fn handle_response(
        &self,
        data: &PayoutsRouterData<PoFulfill>,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PayoutsRouterData<PoFulfill>, errors::ConnectorError> {
        let response: paypal::PaypalFulfillResponse = res
            .response
            .parse_struct("PaypalFulfillResponse")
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

#[cfg(feature = "payouts")]
impl ConnectorIntegration<PoSync, PayoutsData, PayoutsResponseData> for Paypal {
    fn get_url(
        &self,
        req: &PayoutsRouterData<PoSync>,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let batch_id = req.request.connector_payout_id.clone().ok_or(
            errors::ConnectorError::MissingRequiredField {
                field_name: "connector_payout_id".into(),
            },
        )?;
        Ok(format!(
            "{}v1/payments/payouts/{}",
            self.base_url(connectors),
            batch_id
        ))
    }

    fn get_headers(
        &self,
        req: &PayoutsRouterData<PoSync>,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn build_request(
        &self,
        req: &PayoutsRouterData<PoSync>,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let request = RequestBuilder::new()
            .method(Method::Get)
            .url(&PayoutSyncType::get_url(self, req, connectors)?)
            .attach_default_headers()
            .headers(PayoutSyncType::get_headers(self, req, connectors)?)
            .build();

        Ok(Some(request))
    }

    #[instrument(skip_all)]
    fn handle_response(
        &self,
        data: &PayoutsRouterData<PoSync>,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PayoutsRouterData<PoSync>, errors::ConnectorError> {
        let response: paypal::PaypalPayoutSyncResponse = res
            .response
            .parse_struct("PaypalPayoutSyncResponse")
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

#[async_trait::async_trait]
#[cfg(feature = "payouts")]
impl ConnectorIntegration<PoCreate, PayoutsData, PayoutsResponseData> for Paypal {
    fn build_request(
        &self,
        _req: &PayoutsRouterData<PoCreate>,
        _connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        // Eligibility check for wallet is not implemented
        Err(
            errors::ConnectorError::NotImplemented("Payout Eligibility for Paypal".to_string())
                .into(),
        )
    }
}

impl ConnectorIntegration<SetupMandate, SetupMandateRequestData, PaymentsResponseData> for Paypal {
    fn get_headers(
        &self,
        req: &SetupMandateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }
    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }
    fn get_url(
        &self,
        _req: &SetupMandateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!(
            "{}v3/vault/payment-tokens/",
            self.base_url(connectors)
        ))
    }
    fn get_request_body(
        &self,
        req: &SetupMandateRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paypal::PaypalZeroMandateRequest::try_from(req)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &SetupMandateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&SetupMandateType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(SetupMandateType::get_headers(self, req, connectors)?)
                .set_body(SetupMandateType::get_request_body(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &SetupMandateRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<SetupMandateRouterData, errors::ConnectorError> {
        let response: paypal::PaypalSetupMandatesResponse = res
            .response
            .parse_struct("PaypalSetupMandatesResponse")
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

impl ConnectorIntegration<PostSessionTokens, PaymentsPostSessionTokensData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsPostSessionTokensRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }
    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }
    fn get_url(
        &self,
        _req: &PaymentsPostSessionTokensRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!("{}v2/checkout/orders", self.base_url(connectors)))
    }
    fn build_request(
        &self,
        req: &PaymentsPostSessionTokensRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsPostSessionTokensType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(PaymentsPostSessionTokensType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(PaymentsPostSessionTokensType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn get_request_body(
        &self,
        req: &PaymentsPostSessionTokensRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.amount,
            req.request.currency,
        )?;
        let shipping_cost = connector_utils::convert_amount(
            self.amount_converter,
            req.request.shipping_cost.unwrap_or(MinorUnit::zero()),
            req.request.currency,
        )?;
        let order_amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.order_amount,
            req.request.currency,
        )?;
        let connector_router_data = paypal::PaypalRouterData::try_from((
            amount,
            Some(shipping_cost),
            None,
            Some(order_amount),
            req,
        ))?;
        let connector_req = paypal::PaypalPaymentsRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn handle_response(
        &self,
        data: &PaymentsPostSessionTokensRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsPostSessionTokensRouterData, errors::ConnectorError> {
        let response: paypal::PaypalRedirectResponse = res
            .response
            .parse_struct("PaypalRedirectResponse")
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
        self.get_order_error_response(res, event_builder)
    }
}

impl ConnectorIntegration<SdkSessionUpdate, SdkPaymentsSessionUpdateData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &SdkSessionUpdateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &SdkSessionUpdateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let session_id =
            req.request
                .session_id
                .clone()
                .ok_or(errors::ConnectorError::MissingRequiredField {
                    field_name: "session_id".into(),
                })?;
        Ok(format!(
            "{}v2/checkout/orders/{}",
            self.base_url(connectors),
            session_id
        ))
    }

    fn build_request(
        &self,
        req: &SdkSessionUpdateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Patch)
                .url(&SdkSessionUpdateType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(SdkSessionUpdateType::get_headers(self, req, connectors)?)
                .set_body(SdkSessionUpdateType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn get_request_body(
        &self,
        req: &SdkSessionUpdateRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let order_amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.order_amount,
            req.request.currency,
        )?;
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.amount,
            req.request.currency,
        )?;
        let order_tax_amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.order_tax_amount,
            req.request.currency,
        )?;
        let shipping_cost = connector_utils::convert_amount(
            self.amount_converter,
            req.request.shipping_cost.unwrap_or(MinorUnit::zero()),
            req.request.currency,
        )?;
        let connector_router_data = paypal::PaypalRouterData::try_from((
            amount,
            Some(shipping_cost),
            Some(order_tax_amount),
            Some(order_amount),
            req,
        ))?;

        let connector_req = paypal::PaypalUpdateOrderRequest::try_from(&connector_router_data)?;
        // encode only for for urlencoded things.
        Ok(RequestContent::Json(Box::new(
            connector_req.get_inner_value(),
        )))
    }

    fn handle_response(
        &self,
        data: &SdkSessionUpdateRouterData,
        _event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<SdkSessionUpdateRouterData, errors::ConnectorError> {
        router_env::logger::debug!("Expected zero bytes response, skipped parsing of the response");
        // https://developer.paypal.com/docs/api/orders/v2/#orders_patch
        // If 204 status code, then the session was updated successfully.
        let status = if res.status_code == 204 {
            enums::PaymentResourceUpdateStatus::Success
        } else {
            enums::PaymentResourceUpdateStatus::Failure
        };
        Ok(SdkSessionUpdateRouterData {
            response: Ok(PaymentsResponseData::PaymentResourceUpdateResponse { status }),
            ..data.clone()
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

impl ConnectorIntegration<Authorize, PaymentsAuthorizeData, PaymentsResponseData> for Paypal {
    fn get_headers(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let mut headers = self.build_headers(req, connectors)?;
        if let Some(header) =
            Self::get_client_metadata_id_header(req.request.connector_intent_metadata.as_ref())
        {
            headers.push(header);
        }
        Ok(headers)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        match &req.request.payment_method_data {
            PaymentMethodData::Wallet(WalletData::PaypalSdk(paypal_wallet_data)) => {
                let authorize_url = if req.request.is_auto_capture()? {
                    "capture".to_string()
                } else {
                    "authorize".to_string()
                };
                Ok(format!(
                    "{}v2/checkout/orders/{}/{authorize_url}",
                    self.base_url(connectors),
                    paypal_wallet_data.token
                ))
            }
            // BCDC: the order was created and the card confirmed in the legs before, this
            // call settles that order exactly like the PaypalSdk one.
            PaymentMethodData::Card(_) if paypal::is_bcdc_card_payment(&req.request) => {
                let order_id = req
                    .request
                    .order_id
                    .as_ref()
                    .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?;
                let settle_action = if req.request.is_auto_capture()? {
                    "capture"
                } else {
                    "authorize"
                };
                Ok(format!(
                    "{}v2/checkout/orders/{order_id}/{settle_action}",
                    self.base_url(connectors)
                ))
            }
            _ => Ok(format!("{}v2/checkout/orders", self.base_url(connectors))),
        }
    }

    fn get_request_body(
        &self,
        req: &PaymentsAuthorizeRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        if paypal::is_bcdc_card_payment(&req.request) {
            paypal::reject_bcdc_mandate(req.request.setup_future_usage)?;
            return Ok(RequestContent::Json(Box::new(
                paypal::PaypalEmptyRequest {},
            )));
        }
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.currency,
        )?;
        let shipping_cost = connector_utils::convert_amount(
            self.amount_converter,
            req.request.shipping_cost.unwrap_or(MinorUnit::zero()),
            req.request.currency,
        )?;
        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount, Some(shipping_cost), None, None, req))?;
        let connector_req = paypal::PaypalPaymentsRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let payment_method_data = req.request.payment_method_data.clone();
        let req = match payment_method_data {
            PaymentMethodData::Wallet(WalletData::PaypalSdk(_)) => RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsAuthorizeType::get_url(self, req, connectors)?)
                .headers(PaymentsAuthorizeType::get_headers(self, req, connectors)?)
                .build(),
            _ => RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsAuthorizeType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(PaymentsAuthorizeType::get_headers(self, req, connectors)?)
                .set_body(PaymentsAuthorizeType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        };

        Ok(Some(req))
    }

    fn handle_response(
        &self,
        data: &PaymentsAuthorizeRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsAuthorizeRouterData, errors::ConnectorError> {
        let response: PaypalAuthResponse =
            res.response
                .parse_struct("paypal PaypalAuthResponse")
                .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        match response {
            PaypalAuthResponse::PaypalOrdersResponse(response) => {
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);

                RouterData::try_from(ResponseRouterData {
                    response,
                    data: data.clone(),
                    http_code: res.status_code,
                })
            }
            PaypalAuthResponse::PaypalRedirectResponse(response) => {
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                RouterData::try_from(ResponseRouterData {
                    response,
                    data: data.clone(),
                    http_code: res.status_code,
                })
            }
            PaypalAuthResponse::PaypalThreeDsResponse(response) => {
                event_builder.map(|i| i.set_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                RouterData::try_from(ResponseRouterData {
                    response,
                    data: data.clone(),
                    http_code: res.status_code,
                })
            }
        }
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.get_order_error_response(res, event_builder)
    }
}

impl ConnectorIntegration<CreateOrder, CreateOrderRequestData, PaymentsResponseData> for Paypal {
    fn get_headers(
        &self,
        req: &CreateOrderRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        _req: &CreateOrderRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!("{}v2/checkout/orders", self.base_url(connectors)))
    }

    fn get_request_body(
        &self,
        req: &CreateOrderRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.currency,
        )?;
        let connector_req = paypal::PaypalBcdcOrderRequest::try_from((req, amount))?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &CreateOrderRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&CreateOrderType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(CreateOrderType::get_headers(self, req, connectors)?)
                .set_body(CreateOrderType::get_request_body(self, req, connectors)?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &CreateOrderRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<CreateOrderRouterData, errors::ConnectorError> {
        let response: paypal::PaypalBcdcOrderResponse = res
            .response
            .parse_struct("paypal PaypalBcdcOrderResponse")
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
        self.get_order_error_response(res, event_builder)
    }
}

/// PreAuthenticate serves two PayPal calls: the fork's BCDC card confirm (`confirm-guest-payment`
/// on the order created by CreateOrder) and upstream's Set Transaction Context (STC) for PayPal
/// wallet payments of merchants with `enable_stc`. STC only runs for the PayPal wallet, so a card
/// is only ever pre-authenticated by BCDC.
fn is_bcdc_pre_authenticate(req: &PaymentsPreAuthenticateRouterData) -> bool {
    matches!(req.request.payment_method_data, PaymentMethodData::Card(_))
}

impl ConnectorIntegration<PreAuthenticate, PaymentsPreAuthenticateData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsPreAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let mut headers = self.build_headers(req, connectors)?;
        if is_bcdc_pre_authenticate(req) {
            // PayPal ties the device fingerprint of the guest payment to the order.
            headers.push((
                auth_headers::PAYPAL_CLIENT_METADATA_ID.to_string(),
                get_bcdc_order_id(req)?.into_masked(),
            ));
        }
        Ok(headers)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsPreAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        if is_bcdc_pre_authenticate(req) {
            Ok(format!(
                "{}v1/aggregator/partner-checkout/orders/{}/confirm-guest-payment",
                self.base_url(connectors),
                get_bcdc_order_id(req)?
            ))
        } else {
            Ok(format!(
                "{}v1/risk/transaction-contexts",
                self.base_url(connectors)
            ))
        }
    }

    fn get_request_body(
        &self,
        req: &PaymentsPreAuthenticateRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        if is_bcdc_pre_authenticate(req) {
            let connector_req = paypal::PaypalBcdcConfirmRequest::try_from(req)?;
            Ok(RequestContent::Json(Box::new(connector_req)))
        } else {
            let connector_req = paypal::PaypalSetTransactionContextRequest::build(req)?;
            Ok(RequestContent::Json(Box::new(connector_req)))
        }
    }

    fn build_request(
        &self,
        req: &PaymentsPreAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsPreAuthenticateType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(PaymentsPreAuthenticateType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(PaymentsPreAuthenticateType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsPreAuthenticateRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsPreAuthenticateRouterData, errors::ConnectorError> {
        if is_bcdc_pre_authenticate(data) {
            let response: paypal::PaypalBcdcConfirmResponse = res
                .response
                .parse_struct("paypal PaypalBcdcConfirmResponse")
                .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
            event_builder.map(|i| i.set_response_body(&response));
            router_env::logger::info!(connector_response=?response);
            return RouterData::try_from(ResponseRouterData {
                response,
                data: data.clone(),
                http_code: res.status_code,
            });
        }
        // The Set Transaction Context API can respond with an empty body or a body echoing back
        // the transaction context. Either way, the response contents are informational only -
        // the fraud risk assessment is performed by PayPal during payment authorization.
        let connector_response_reference_id = if res.response.is_empty() {
            None
        } else {
            let response: paypal::PaypalSetTransactionContextResponse = res
                .response
                .parse_struct("paypal PaypalSetTransactionContextResponse")
                .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
            event_builder.map(|i| i.set_response_body(&response));
            router_env::logger::info!(connector_response=?response);
            response.tracking_id
        };

        Ok(PaymentsPreAuthenticateRouterData {
            response: Ok(PaymentsResponseData::TransactionResponse {
                resource_id: ResponseId::NoResponseId,
                redirection_data: Box::new(None),
                mandate_reference: Box::new(None),
                connector_metadata: None,
                network_txn_id: None,
                network_txn_link_id: None,
                connector_response_reference_id,
                incremental_authorization_allowed: None,
                authentication_data: None,
                charges: None,
                payment_account_reference: None,
            }),
            ..data.clone()
        })
    }

    // The error carries no request to tell the two calls apart, so the body decides: the BCDC
    // orders call answers with the orders error envelope; anything that does not parse as one
    // (e.g. an STC error whose `details[]` lacks `description`) goes through the payments parser,
    // as upstream reads STC errors.
    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        let is_order_error = res.response.is_empty()
            || res
                .response
                .parse_struct::<paypal::PaypalOrderErrorResponse>("PaypalOrderErrorResponse")
                .is_ok();
        if is_order_error {
            self.get_order_error_response(res, event_builder)
        } else {
            self.build_error_response(res, event_builder)
        }
    }
}

fn get_bcdc_order_id(
    req: &PaymentsPreAuthenticateRouterData,
) -> CustomResult<String, errors::ConnectorError> {
    req.request.order_id.clone().ok_or_else(|| {
        errors::ConnectorError::MissingRequiredField {
            field_name: "order_id".into(),
        }
        .into()
    })
}

impl
    ConnectorIntegration<ExtendAuthorization, PaymentsExtendAuthorizationData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsExtendAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsExtendAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_meta.clone())?;
        let incremental_authorization_id = paypal_meta.incremental_authorization_id.ok_or(
            errors::ConnectorError::RequestEncodingFailedWithReason(
                "Missing incremental_authorization_id id".to_string(),
            ),
        )?;
        Ok(format!(
            "{}v2/payments/authorizations/{}/reauthorize",
            self.base_url(connectors),
            incremental_authorization_id
        ))
    }

    fn get_request_body(
        &self,
        req: &PaymentsExtendAuthorizationRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount,
            req.request.currency,
        )?;

        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount, None, None, None, req))?;
        let connector_req =
            paypal::PaypalExtendAuthorizationRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsExtendAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&ExtendedAuthorizationType::get_url(self, req, connectors)?)
                .attach_default_headers()
                .headers(ExtendedAuthorizationType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(ExtendedAuthorizationType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsExtendAuthorizationRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsExtendAuthorizationRouterData, errors::ConnectorError> {
        let response: paypal::PaypalExtendedAuthResponse = res
            .response
            .parse_struct("Paypal PaypalExtendedAuthResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        RouterData::try_from(ResponseRouterData {
            response,
            data: data.clone(),
            http_code: res.status_code,
        })
        .change_context(errors::ConnectorError::ResponseHandlingFailed)
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

impl PaymentIncrementalAuthorization for Paypal {}

impl
    ConnectorIntegration<
        IncrementalAuthorization,
        PaymentsIncrementalAuthorizationData,
        PaymentsResponseData,
    > for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsIncrementalAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_http_method(&self) -> Method {
        Method::Post
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsIncrementalAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_meta.clone())?;
        let incremental_authorization_id = paypal_meta.incremental_authorization_id.ok_or(
            errors::ConnectorError::RequestEncodingFailedWithReason(
                "Missing incremental authorization id".to_string(),
            ),
        )?;
        Ok(format!(
            "{}v2/payments/authorizations/{}/reauthorize",
            self.base_url(connectors),
            incremental_authorization_id
        ))
    }

    fn get_request_body(
        &self,
        req: &PaymentsIncrementalAuthorizationRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            MinorUnit::new(req.request.total_amount),
            req.request.currency,
        )?;
        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount, None, None, None, req))?;
        let connector_req = paypal::PaypalIncrementalAuthRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsIncrementalAuthorizationRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&IncrementalAuthorizationType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(IncrementalAuthorizationType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(IncrementalAuthorizationType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsIncrementalAuthorizationRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<
        RouterData<
            IncrementalAuthorization,
            PaymentsIncrementalAuthorizationData,
            PaymentsResponseData,
        >,
        errors::ConnectorError,
    > {
        let response: PaypalIncrementalAuthResponse = res
            .response
            .parse_struct("Paypal IncrementalAuthResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        RouterData::try_from(ResponseRouterData {
            response,
            data: data.clone(),
            http_code: res.status_code,
        })
        .change_context(errors::ConnectorError::ResponseHandlingFailed)
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

impl api::PaymentsPostAuthenticate for Paypal {}

impl ConnectorIntegration<PostAuthenticate, PaymentsPostAuthenticateData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsPostAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_url(
        &self,
        req: &PaymentsPostAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let order_id = req
            .request
            .connector_transaction_id
            .to_owned()
            .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?;
        Ok(format!(
            "{}v2/checkout/orders/{}?fields=payment_source",
            self.base_url(connectors),
            order_id,
        ))
    }

    fn build_request(
        &self,
        req: &PaymentsPostAuthenticateRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Get)
                .url(&PaymentsPostAuthenticateType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(PaymentsPostAuthenticateType::get_headers(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsPostAuthenticateRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsPostAuthenticateRouterData, errors::ConnectorError> {
        let response: paypal::PaypalPostAuthenticateResponse = res
            .response
            .parse_struct("paypal PaypalPostAuthenticateResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;

        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);

        let (status, response) = match PaymentsResponseData::try_from(response) {
            Ok(data) => (enums::AttemptStatus::AuthenticationSuccessful, Ok(data)),
            Err(error) => {
                let mut error: ErrorResponse = error;
                error.status_code = res.status_code;
                (enums::AttemptStatus::Failure, Err(error))
            }
        };

        Ok(PaymentsPostAuthenticateRouterData {
            status,
            response,
            ..data.clone()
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

impl ConnectorIntegration<CompleteAuthorize, CompleteAuthorizeData, PaymentsResponseData>
    for Paypal
{
    fn get_headers(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let mut headers = self.build_headers(req, connectors)?;
        if let Some(header) =
            Self::get_client_metadata_id_header(req.request.connector_intent_metadata.as_ref())
        {
            headers.push(header);
        }
        Ok(headers)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let complete_authorize_url = if req.request.is_auto_capture()? {
            "capture".to_string()
        } else {
            "authorize".to_string()
        };
        Ok(format!(
            "{}v2/checkout/orders/{}/{complete_authorize_url}",
            self.base_url(connectors),
            req.request
                .connector_transaction_id
                .clone()
                .ok_or(errors::ConnectorError::MissingConnectorTransactionID)?
        ))
    }

    fn build_request(
        &self,
        req: &PaymentsCompleteAuthorizeRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsCompleteAuthorizeType::get_url(
                    self, req, connectors,
                )?)
                .headers(PaymentsCompleteAuthorizeType::get_headers(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsCompleteAuthorizeRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsCompleteAuthorizeRouterData, errors::ConnectorError> {
        let response: paypal::PaypalOrdersResponse = res
            .response
            .parse_struct("paypal PaypalOrdersResponse")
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

impl ConnectorIntegration<PSync, PaymentsSyncData, PaymentsResponseData> for Paypal {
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
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_meta.clone())?;
        psync_url(
            self.base_url(connectors),
            req.payment_method,
            req.status,
            &req.request.connector_transaction_id,
            paypal_meta,
        )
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
        let response: paypal::PaypalSyncResponse = res
            .response
            .parse_struct("paypal SyncResponse")
            .change_context(errors::ConnectorError::ResponseDeserializationFailed)?;
        event_builder.map(|i| i.set_response_body(&response));
        router_env::logger::info!(connector_response=?response);
        // Built from the response BEFORE it is consumed below. Only the orders endpoint lists
        // refunds, and it includes the ones made outside Hyperswitch (PayPal dashboard).
        let reported_activity = match &response {
            paypal::PaypalSyncResponse::PaypalOrdersSyncResponse(order) => {
                order.reported_activity(data.request.currency, self.amount_converter)
            }
            paypal::PaypalSyncResponse::PaypalThreeDsSyncResponse(_)
            | paypal::PaypalSyncResponse::PaypalRedirectSyncResponse(_)
            | paypal::PaypalSyncResponse::PaypalPaymentsSyncResponse(_) => None,
        };
        let orders_sync_of_card = settled_card_sync_uses_orders(
            data.payment_method,
            data.status,
            &data.request.connector_transaction_id,
        );
        let router_data = RouterData::foreign_try_from((
            ResponseRouterData {
                response,
                data: data.clone(),
                http_code: res.status_code,
            },
            data.request.payment_experience,
        ))?;
        Ok(paypal::finish_payment_sync(
            router_data,
            data.status,
            &data.request.connector_transaction_id,
            reported_activity,
            orders_sync_of_card,
        ))
    }

    fn get_error_response(
        &self,
        res: Response,
        event_builder: Option<&mut ConnectorEvent>,
    ) -> CustomResult<ErrorResponse, errors::ConnectorError> {
        self.build_error_response(res, event_builder)
    }
}

/// A settled card attempt is synced through the orders endpoint, the only one that lists the
/// refunds of the order (the captures and authorizations endpoints do not), so a refund made on
/// the PayPal dashboard becomes visible. Wallet and bank redirect attempts already sync through
/// the orders endpoint. The order id is the connector transaction id of the attempt for every
/// PayPal card flow (authorize, capture and the captures sync all keep it); an attempt without
/// one keeps the URL it always had.
fn settled_card_sync_uses_orders(
    payment_method: enums::PaymentMethod,
    attempt_status: enums::AttemptStatus,
    connector_transaction_id: &ResponseId,
) -> bool {
    !matches!(
        payment_method,
        enums::PaymentMethod::Wallet | enums::PaymentMethod::BankRedirect
    ) && paypal::is_settled_attempt(attempt_status)
        && connector_transaction_id
            .get_connector_transaction_id()
            .is_ok()
}

fn psync_url(
    base_url: &str,
    payment_method: enums::PaymentMethod,
    attempt_status: enums::AttemptStatus,
    connector_transaction_id: &ResponseId,
    paypal_meta: PaypalMeta,
) -> CustomResult<String, errors::ConnectorError> {
    let orders_url = || -> CustomResult<String, errors::ConnectorError> {
        Ok(format!(
            "{base_url}v2/checkout/orders/{}",
            connector_transaction_id
                .get_connector_transaction_id()
                .change_context(errors::ConnectorError::MissingConnectorTransactionID)?
        ))
    };
    match payment_method {
        enums::PaymentMethod::Wallet | enums::PaymentMethod::BankRedirect => orders_url(),
        _ if settled_card_sync_uses_orders(
            payment_method,
            attempt_status,
            connector_transaction_id,
        ) =>
        {
            orders_url()
        }
        _ => {
            let psync_url = match paypal_meta.psync_flow {
                transformers::PaypalPaymentIntent::Authorize => {
                    let authorize_id = paypal_meta.authorize_id.ok_or(
                        errors::ConnectorError::RequestEncodingFailedWithReason(
                            "Missing Authorize id".to_string(),
                        ),
                    )?;
                    format!("{base_url}v2/payments/authorizations/{authorize_id}")
                }
                transformers::PaypalPaymentIntent::Capture => {
                    let capture_id = paypal_meta.capture_id.ok_or(
                        errors::ConnectorError::RequestEncodingFailedWithReason(
                            "Missing Capture id".to_string(),
                        ),
                    )?;
                    format!("{base_url}v2/payments/captures/{capture_id}")
                }
                // only set when payment is done through card 3DS
                //because no authorize or capture id is generated during payment authorize call for card 3DS
                transformers::PaypalPaymentIntent::Authenticate
                | transformers::PaypalPaymentIntent::Unknown => orders_url()?,
            };
            Ok(psync_url)
        }
    }
}

impl ConnectorIntegration<Capture, PaymentsCaptureData, PaymentsResponseData> for Paypal {
    fn get_headers(
        &self,
        req: &PaymentsCaptureRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        self.build_headers(req, connectors)
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &PaymentsCaptureRouterData,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_meta.clone())?;
        let authorize_id = paypal_meta.authorize_id.ok_or(
            errors::ConnectorError::RequestEncodingFailedWithReason(
                "Missing Authorize id".to_string(),
            ),
        )?;
        Ok(format!(
            "{}v2/payments/authorizations/{}/capture",
            self.base_url(connectors),
            authorize_id
        ))
    }

    fn get_request_body(
        &self,
        req: &PaymentsCaptureRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount_to_capture = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_amount_to_capture,
            req.request.currency,
        )?;
        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount_to_capture, None, None, None, req))?;
        let connector_req = paypal::PaypalPaymentsCaptureRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &PaymentsCaptureRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&PaymentsCaptureType::get_url(self, req, connectors)?)
                .headers(PaymentsCaptureType::get_headers(self, req, connectors)?)
                .set_body(PaymentsCaptureType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &PaymentsCaptureRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsCaptureRouterData, errors::ConnectorError> {
        let response: paypal::PaypalCaptureResponse = res
            .response
            .parse_struct("Paypal PaymentsCaptureResponse")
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

impl ConnectorIntegration<Void, PaymentsCancelData, PaymentsResponseData> for Paypal {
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
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_meta.clone())?;
        let authorize_id = paypal_meta.authorize_id.ok_or(
            errors::ConnectorError::RequestEncodingFailedWithReason(
                "Missing Authorize id".to_string(),
            ),
        )?;
        Ok(format!(
            "{}v2/payments/authorizations/{}/void",
            self.base_url(connectors),
            authorize_id,
        ))
    }

    fn build_request(
        &self,
        req: &PaymentsCancelRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let request = RequestBuilder::new()
            .method(Method::Post)
            .url(&PaymentsVoidType::get_url(self, req, connectors)?)
            .headers(PaymentsVoidType::get_headers(self, req, connectors)?)
            .build();

        Ok(Some(request))
    }

    fn handle_response(
        &self,
        data: &PaymentsCancelRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<PaymentsCancelRouterData, errors::ConnectorError> {
        let response: paypal::PaypalPaymentsCancelResponse = res
            .response
            .parse_struct("PaymentCancelResponse")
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

impl ConnectorIntegration<Execute, RefundsData, RefundsResponseData> for Paypal {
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
        let paypal_meta: PaypalMeta = to_connector_meta(req.request.connector_metadata.clone())?;
        let capture_id = paypal_meta.capture_id.ok_or(
            errors::ConnectorError::RequestEncodingFailedWithReason(
                "Missing Capture id".to_string(),
            ),
        )?;
        Ok(format!(
            "{}v2/payments/captures/{}/refund",
            self.base_url(connectors),
            capture_id,
        ))
    }

    fn get_request_body(
        &self,
        req: &RefundsRouterData<Execute>,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let amount = connector_utils::convert_amount(
            self.amount_converter,
            req.request.minor_refund_amount,
            req.request.currency,
        )?;
        let connector_router_data =
            paypal::PaypalRouterData::try_from((amount, None, None, None, req))?;
        let connector_req = paypal::PaypalRefundRequest::try_from(&connector_router_data)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &RefundsRouterData<Execute>,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        let request = RequestBuilder::new()
            .method(Method::Post)
            .url(&RefundExecuteType::get_url(self, req, connectors)?)
            .headers(RefundExecuteType::get_headers(self, req, connectors)?)
            .set_body(RefundExecuteType::get_request_body(self, req, connectors)?)
            .build();

        Ok(Some(request))
    }

    fn handle_response(
        &self,
        data: &RefundsRouterData<Execute>,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<RefundsRouterData<Execute>, errors::ConnectorError> {
        let response: paypal::RefundResponse =
            res.response
                .parse_struct("paypal RefundResponse")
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

impl ConnectorIntegration<RSync, RefundsData, RefundsResponseData> for Paypal {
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
        Ok(format!(
            "{}v2/payments/refunds/{}",
            self.base_url(connectors),
            req.request.get_connector_refund_id()?
        ))
    }

    fn build_request(
        &self,
        req: &RefundSyncRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Get)
                .url(&RefundSyncType::get_url(self, req, connectors)?)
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
        let response: paypal::RefundSyncResponse = res
            .response
            .parse_struct("paypal RefundSyncResponse")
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

impl
    ConnectorIntegration<
        VerifyWebhookSource,
        VerifyWebhookSourceRequestData,
        VerifyWebhookSourceResponseData,
    > for Paypal
{
    fn get_headers(
        &self,
        req: &RouterData<
            VerifyWebhookSource,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let auth = paypal::PaypalAuthType::try_from(&req.connector_auth_type)?;
        let credentials = auth.get_credentials()?;
        let auth_val = credentials.generate_authorization_value();

        Ok(vec![
            (
                headers::CONTENT_TYPE.to_string(),
                VerifyWebhookSourceType::get_content_type(self)
                    .to_string()
                    .into(),
            ),
            (headers::AUTHORIZATION.to_string(), auth_val.into_masked()),
            (
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID.to_string(),
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE
                    .to_string()
                    .into(),
            ),
        ])
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        _req: &RouterData<
            VerifyWebhookSource,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >,
        connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(format!(
            "{}v1/notifications/verify-webhook-signature",
            self.base_url(connectors)
        ))
    }

    fn build_request(
        &self,
        req: &VerifyWebhookSourceRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        // A refund webhook routed to a sync of its parent payment is never verified: core then
        // runs a live payment sync instead of consuming the refund resource as the order sync
        // response it is not (same rule as Stripe's `charge.refunded`). Without a request, the
        // verification keeps its initial error response and core reads it as unverified. The
        // event only tells that something changed, so a forged one can at worst cause one extra
        // read with the merchant's own credentials.
        if paypal::refund_webhook_parent_attempt_id(&req.request.webhook_body).is_some() {
            return Ok(None);
        }
        let request = RequestBuilder::new()
            .method(Method::Post)
            .url(&VerifyWebhookSourceType::get_url(self, req, connectors)?)
            .headers(VerifyWebhookSourceType::get_headers(self, req, connectors)?)
            .set_body(VerifyWebhookSourceType::get_request_body(
                self, req, connectors,
            )?)
            .build();
        Ok(Some(request))
    }

    fn get_request_body(
        &self,
        req: &RouterData<
            VerifyWebhookSource,
            VerifyWebhookSourceRequestData,
            VerifyWebhookSourceResponseData,
        >,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paypal::PaypalSourceVerificationRequest::try_from(&req.request)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn handle_response(
        &self,
        data: &VerifyWebhookSourceRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<VerifyWebhookSourceRouterData, errors::ConnectorError> {
        let response: paypal::PaypalSourceVerificationResponse = res
            .response
            .parse_struct("paypal PaypalSourceVerificationResponse")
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

#[async_trait::async_trait]
impl IncomingWebhook for Paypal {
    fn get_webhook_object_reference_id(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<api_models::webhooks::ObjectReferenceId, errors::ConnectorError> {
        let payload: paypal::PaypalWebhooksBody =
            request
                .body
                .parse_struct("PaypalWebhooksBody")
                .change_context(errors::ConnectorError::WebhookReferenceIdNotFound)?;
        let refund_parent_attempt_id = payload.refund_parent_attempt_id();
        match payload.resource {
            paypal::PaypalResource::PaypalCardWebhooks(resource) => {
                Ok(api_models::webhooks::ObjectReferenceId::PaymentId(
                    api_models::payments::PaymentIdType::ConnectorTransactionId(
                        resource.supplementary_data.related_ids.order_id,
                    ),
                ))
            }
            paypal::PaypalResource::PaypalRedirectsWebhooks(resource) => {
                Ok(api_models::webhooks::ObjectReferenceId::PaymentId(
                    api_models::payments::PaymentIdType::PaymentAttemptId(
                        resource
                            .purchase_units
                            .first()
                            .and_then(|unit| unit.invoice_id.clone().or(unit.reference_id.clone()))
                            .ok_or(errors::ConnectorError::WebhookReferenceIdNotFound)?,
                    ),
                ))
            }
            // A refund made on the PayPal dashboard is unknown to Hyperswitch, so routing it by
            // its refund id ends in "resource not found" and PayPal retries it for days. When the
            // refund names the attempt that created the order, the webhook syncs that payment
            // instead, and the sync reports every refund of the order: it creates the external
            // ones and updates the ones Hyperswitch made (matched by `connector_refund_id`).
            paypal::PaypalResource::PaypalRefundWebhooks(resource) => {
                Ok(match refund_parent_attempt_id {
                    Some(attempt_id) => api_models::webhooks::ObjectReferenceId::PaymentId(
                        api_models::payments::PaymentIdType::PaymentAttemptId(attempt_id),
                    ),
                    None => api_models::webhooks::ObjectReferenceId::RefundId(
                        api_models::webhooks::RefundIdType::ConnectorRefundId(resource.id),
                    ),
                })
            }
            paypal::PaypalResource::PaypalDisputeWebhooks(resource) => {
                let transaction = resource
                    .disputed_transactions
                    .first()
                    .ok_or(errors::ConnectorError::WebhookReferenceIdNotFound)?;
                // `seller_transaction_id` is the capture id, while Hyperswitch stores the order id
                // as the connector transaction id, so it never finds the payment. The invoice
                // number is the order's `invoice_id`, i.e. the attempt reference Hyperswitch sent.
                //
                // Assumption: that reference is the default one, the attempt id. A merchant
                // with `payment_id_as_connector_request_id` sends the payment id instead, which
                // does not resolve as an attempt id and ends in the webhook error path. Orders
                // created outside Hyperswitch never matched a payment through either id.
                let payment_id = match transaction.invoice_number.clone() {
                    Some(invoice_number) => {
                        api_models::payments::PaymentIdType::PaymentAttemptId(invoice_number)
                    }
                    None => api_models::payments::PaymentIdType::ConnectorTransactionId(
                        transaction.seller_transaction_id.clone(),
                    ),
                };
                Ok(api_models::webhooks::ObjectReferenceId::PaymentId(
                    payment_id,
                ))
            }
            #[cfg(feature = "payouts")]
            paypal::PaypalResource::PaypalBatchPayoutWebhooks(resource) => {
                Ok(api_models::webhooks::ObjectReferenceId::PayoutId(
                    api_models::webhooks::PayoutIdType::ConnectorPayoutId(
                        resource.batch_header.payout_batch_id,
                    ),
                ))
            }
            #[cfg(feature = "payouts")]
            paypal::PaypalResource::PaypalItemPayoutWebhooks(resource) => {
                Ok(api_models::webhooks::ObjectReferenceId::PayoutId(
                    api_models::webhooks::PayoutIdType::PayoutAttemptId(resource.sender_batch_id),
                ))
            }
        }
    }

    fn get_webhook_event_type(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
        _context: Option<&WebhookContext>,
    ) -> CustomResult<api_models::webhooks::IncomingWebhookEvent, errors::ConnectorError> {
        if request.body.is_empty() {
            return Ok(api_models::webhooks::IncomingWebhookEvent::EndpointVerification);
        }

        let payload: paypal::PaypalWebooksEventType = request
            .body
            .parse_struct("PaypalWebooksEventType")
            .change_context(errors::ConnectorError::WebhookResponseEncodingFailed)?;
        // A refund routed to a sync of its parent payment (see `get_webhook_object_reference_id`).
        // `PaymentIntentProcessing` is only a routing label for the payments webhook flow, as for
        // Stripe's `charge.refunded`: the webhook reaches core unverified (see the source
        // verification request), so the sync derives everything from PayPal and the attempt, and
        // it triggers no mandate update.
        if matches!(
            payload.event_type,
            PaypalWebhookEventType::PaymentCaptureRefunded
        ) && paypal::refund_webhook_parent_attempt_id(request.body).is_some()
        {
            return Ok(api_models::webhooks::IncomingWebhookEvent::PaymentIntentProcessing);
        }
        // A resolved or updated dispute takes its event from the dispute itself, which PayPal
        // sends as the `resource` (outcome at `resource.dispute_outcome.outcome_code`).
        let dispute = match payload.event_type {
            PaypalWebhookEventType::CustomerDisputeResolved
            | PaypalWebhookEventType::CustomerDisputedUpdated => Some(
                request
                    .body
                    .parse_struct::<paypal::PaypalDisputeEventBody>("PaypalDisputeEventBody")
                    .change_context(errors::ConnectorError::WebhookResponseEncodingFailed)?
                    .resource,
            ),
            PaypalWebhookEventType::CustomerDisputeCreated
            | PaypalWebhookEventType::RiskDisputeCreated
            | PaypalWebhookEventType::PaymentAuthorizationCreated
            | PaypalWebhookEventType::PaymentAuthorizationVoided
            | PaypalWebhookEventType::PaymentCaptureDeclined
            | PaypalWebhookEventType::PaymentCaptureCompleted
            | PaypalWebhookEventType::PaymentCapturePending
            | PaypalWebhookEventType::PaymentCaptureRefunded
            | PaypalWebhookEventType::CheckoutOrderApproved
            | PaypalWebhookEventType::CheckoutOrderCompleted
            | PaypalWebhookEventType::CheckoutOrderProcessed
            | PaypalWebhookEventType::Unknown => None,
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
            | PaypalWebhookEventType::PayoutsItemUnclaimed => None,
        };

        Ok(transformers::get_payapl_webhooks_event(
            payload.event_type,
            dispute,
        ))
    }

    fn get_webhook_resource_object(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
    ) -> CustomResult<Box<dyn hyperswitch_masking::ErasedMaskSerialize>, errors::ConnectorError>
    {
        let details: paypal::PaypalWebhooksBody =
            request
                .body
                .parse_struct("PaypalWebhooksBody")
                .change_context(errors::ConnectorError::WebhookResourceObjectNotFound)?;
        Ok(match details.resource {
            paypal::PaypalResource::PaypalCardWebhooks(resource) => Box::new(
                paypal::PaypalPaymentsSyncResponse::try_from((*resource, details.event_type))?,
            ),
            paypal::PaypalResource::PaypalRedirectsWebhooks(resource) => Box::new(
                paypal::PaypalOrdersResponse::try_from((*resource, details.event_type))?,
            ),
            paypal::PaypalResource::PaypalRefundWebhooks(resource) => Box::new(
                paypal::RefundSyncResponse::try_from((*resource, details.event_type))?,
            ),
            paypal::PaypalResource::PaypalDisputeWebhooks(_) => Box::new(details),
            #[cfg(feature = "payouts")]
            paypal::PaypalResource::PaypalBatchPayoutWebhooks(resource) => {
                Box::new(paypal::PaypalPayoutSyncResponse::try_from(*resource)?)
            }
            #[cfg(feature = "payouts")]
            paypal::PaypalResource::PaypalItemPayoutWebhooks(resource) => Box::new(
                paypal::PaypalPayoutSyncResponse::try_from((*resource, details.event_type))?,
            ),
        })
    }

    fn get_dispute_details(
        &self,
        request: &IncomingWebhookRequestDetails<'_>,
        _context: Option<&WebhookContext>,
    ) -> CustomResult<disputes::DisputePayload, errors::ConnectorError> {
        let webhook_payload: paypal::PaypalWebhooksBody = request
            .body
            .parse_struct("PaypalWebhooksBody")
            .change_context(errors::ConnectorError::WebhookBodyDecodingFailed)?;
        match webhook_payload.resource {
            transformers::PaypalResource::PaypalCardWebhooks(_)
            | transformers::PaypalResource::PaypalRedirectsWebhooks(_)
            | transformers::PaypalResource::PaypalRefundWebhooks(_) => {
                Err(errors::ConnectorError::ResponseDeserializationFailed)
                    .attach_printable("Expected Dispute webhooks,but found other webhooks")?
            }
            #[cfg(feature = "payouts")]
            transformers::PaypalResource::PaypalBatchPayoutWebhooks(_)
            | transformers::PaypalResource::PaypalItemPayoutWebhooks(_) => {
                Err(errors::ConnectorError::ResponseDeserializationFailed)
                    .attach_printable("Expected Dispute webhooks,but found other webhooks")?
            }
            transformers::PaypalResource::PaypalDisputeWebhooks(payload) => {
                let connector_status = match payload.status {
                    transformers::DisputeStatus::Unknown => {
                        return Err(error_stack::Report::new(
                            errors::ConnectorError::WebhookBodyDecodingFailed,
                        ))
                        .attach_printable(
                            "Received unknown paypal dispute status; cannot determine outcome without explicit mapping",
                        );
                    }
                    ref known => known.to_string(),
                };
                let dispute_stage = api_models::enums::DisputeStage::try_from(
                    payload.dispute_life_cycle_stage.clone(),
                )?;
                let amt = connector_utils::convert_back_amount_to_minor_units(
                    self.amount_converter,
                    payload.dispute_amount.value,
                    payload.dispute_amount.currency_code,
                )?;
                Ok(disputes::DisputePayload {
                    amount: connector_utils::convert_amount(
                        self.amount_converter_webhooks,
                        amt,
                        payload.dispute_amount.currency_code,
                    )?,
                    currency: payload.dispute_amount.currency_code,
                    dispute_stage,
                    connector_status,
                    connector_dispute_id: payload.dispute_id,
                    connector_reason: payload.reason.clone(),
                    connector_reason_code: payload.reason,
                    challenge_required_by: None,
                    created_at: payload.create_time,
                    updated_at: payload.update_time,
                    additional_details: None,
                })
            }
        }
    }
}

impl ConnectorRedirectResponse for Paypal {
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

impl ConnectorErrorTypeMapping for Paypal {
    fn get_connector_error_type(
        &self,
        error_code: String,
        _error_message: String,
    ) -> ConnectorErrorType {
        match error_code.as_str() {
            "CANNOT_BE_NEGATIVE" => ConnectorErrorType::UserError,
            "CANNOT_BE_ZERO_OR_NEGATIVE" => ConnectorErrorType::UserError,
            "CARD_EXPIRED" => ConnectorErrorType::UserError,
            "DECIMAL_PRECISION" => ConnectorErrorType::UserError,
            "DUPLICATE_INVOICE_ID" => ConnectorErrorType::UserError,
            "INSTRUMENT_DECLINED" => ConnectorErrorType::BusinessError,
            "INTERNAL_SERVER_ERROR" => ConnectorErrorType::TechnicalError,
            "INVALID_ACCOUNT_STATUS" => ConnectorErrorType::BusinessError,
            "INVALID_CURRENCY_CODE" => ConnectorErrorType::UserError,
            "INVALID_PARAMETER_SYNTAX" => ConnectorErrorType::UserError,
            "INVALID_PARAMETER_VALUE" => ConnectorErrorType::UserError,
            "INVALID_RESOURCE_ID" => ConnectorErrorType::UserError,
            "INVALID_STRING_LENGTH" => ConnectorErrorType::UserError,
            "MISSING_REQUIRED_PARAMETER" => ConnectorErrorType::UserError,
            "PAYER_ACCOUNT_LOCKED_OR_CLOSED" => ConnectorErrorType::BusinessError,
            "PAYER_ACCOUNT_RESTRICTED" => ConnectorErrorType::BusinessError,
            "PAYER_CANNOT_PAY" => ConnectorErrorType::BusinessError,
            "PERMISSION_DENIED" => ConnectorErrorType::BusinessError,
            "INVALID_ARRAY_MAX_ITEMS" => ConnectorErrorType::UserError,
            "INVALID_ARRAY_MIN_ITEMS" => ConnectorErrorType::UserError,
            "INVALID_COUNTRY_CODE" => ConnectorErrorType::UserError,
            "NOT_SUPPORTED" => ConnectorErrorType::BusinessError,
            "PAYPAL_REQUEST_ID_REQUIRED" => ConnectorErrorType::UserError,
            "MALFORMED_REQUEST_JSON" => ConnectorErrorType::UserError,
            "PERMISSION_DENIED_FOR_DONATION_ITEMS" => ConnectorErrorType::BusinessError,
            "MALFORMED_REQUEST" => ConnectorErrorType::TechnicalError,
            "AMOUNT_MISMATCH" => ConnectorErrorType::UserError,
            "BILLING_ADDRESS_INVALID" => ConnectorErrorType::UserError,
            "CITY_REQUIRED" => ConnectorErrorType::UserError,
            "DONATION_ITEMS_NOT_SUPPORTED" => ConnectorErrorType::BusinessError,
            "DUPLICATE_REFERENCE_ID" => ConnectorErrorType::UserError,
            "INVALID_PAYER_ID" => ConnectorErrorType::UserError,
            "ITEM_TOTAL_REQUIRED" => ConnectorErrorType::UserError,
            "MAX_VALUE_EXCEEDED" => ConnectorErrorType::UserError,
            "MISSING_PICKUP_ADDRESS" => ConnectorErrorType::UserError,
            "MULTI_CURRENCY_ORDER" => ConnectorErrorType::BusinessError,
            "MULTIPLE_ITEM_CATEGORIES" => ConnectorErrorType::UserError,
            "MULTIPLE_SHIPPING_ADDRESS_NOT_SUPPORTED" => ConnectorErrorType::UserError,
            "MULTIPLE_SHIPPING_TYPE_NOT_SUPPORTED" => ConnectorErrorType::BusinessError,
            "PAYEE_ACCOUNT_INVALID" => ConnectorErrorType::UserError,
            "PAYEE_ACCOUNT_LOCKED_OR_CLOSED" => ConnectorErrorType::UserError,
            "REFERENCE_ID_REQUIRED" => ConnectorErrorType::UserError,
            "PAYMENT_SOURCE_CANNOT_BE_USED" => ConnectorErrorType::BusinessError,
            "PAYMENT_SOURCE_DECLINED_BY_PROCESSOR" => ConnectorErrorType::BusinessError,
            "PAYMENT_SOURCE_INFO_CANNOT_BE_VERIFIED" => ConnectorErrorType::BusinessError,
            "POSTAL_CODE_REQUIRED" => ConnectorErrorType::UserError,
            "SHIPPING_ADDRESS_INVALID" => ConnectorErrorType::UserError,
            "TAX_TOTAL_MISMATCH" => ConnectorErrorType::UserError,
            "TAX_TOTAL_REQUIRED" => ConnectorErrorType::UserError,
            "UNSUPPORTED_INTENT" => ConnectorErrorType::BusinessError,
            "UNSUPPORTED_PAYMENT_INSTRUCTION" => ConnectorErrorType::UserError,
            "SHIPPING_TYPE_NOT_SUPPORTED_FOR_CLIENT" => ConnectorErrorType::BusinessError,
            "UNSUPPORTED_SHIPPING_TYPE" => ConnectorErrorType::BusinessError,
            "PREFERRED_SHIPPING_OPTION_AMOUNT_MISMATCH" => ConnectorErrorType::UserError,
            "CARD_CLOSED" => ConnectorErrorType::BusinessError,
            "ORDER_CANNOT_BE_SAVED" => ConnectorErrorType::BusinessError,
            "SAVE_ORDER_NOT_SUPPORTED" => ConnectorErrorType::BusinessError,
            "FIELD_NOT_PATCHABLE" => ConnectorErrorType::UserError,
            "AMOUNT_NOT_PATCHABLE" => ConnectorErrorType::UserError,
            "INVALID_PATCH_OPERATION" => ConnectorErrorType::UserError,
            "PAYEE_ACCOUNT_NOT_SUPPORTED" => ConnectorErrorType::UserError,
            "PAYEE_ACCOUNT_NOT_VERIFIED" => ConnectorErrorType::UserError,
            "PAYEE_NOT_CONSENTED" => ConnectorErrorType::UserError,
            "INVALID_JSON_POINTER_FORMAT" => ConnectorErrorType::BusinessError,
            "INVALID_PARAMETER" => ConnectorErrorType::UserError,
            "NOT_PATCHABLE" => ConnectorErrorType::BusinessError,
            "PATCH_VALUE_REQUIRED" => ConnectorErrorType::UserError,
            "PATCH_PATH_REQUIRED" => ConnectorErrorType::UserError,
            "REFERENCE_ID_NOT_FOUND" => ConnectorErrorType::UserError,
            "SHIPPING_OPTION_NOT_SELECTED" => ConnectorErrorType::UserError,
            "SHIPPING_OPTIONS_NOT_SUPPORTED" => ConnectorErrorType::BusinessError,
            "MULTIPLE_SHIPPING_OPTION_SELECTED" => ConnectorErrorType::UserError,
            "ORDER_ALREADY_COMPLETED" => ConnectorErrorType::BusinessError,
            "ACTION_DOES_NOT_MATCH_INTENT" => ConnectorErrorType::BusinessError,
            "AGREEMENT_ALREADY_CANCELLED" => ConnectorErrorType::BusinessError,
            "BILLING_AGREEMENT_NOT_FOUND" => ConnectorErrorType::BusinessError,
            "DOMESTIC_TRANSACTION_REQUIRED" => ConnectorErrorType::BusinessError,
            "ORDER_NOT_APPROVED" => ConnectorErrorType::UserError,
            "MAX_NUMBER_OF_PAYMENT_ATTEMPTS_EXCEEDED" => ConnectorErrorType::TechnicalError,
            "PAYEE_BLOCKED_TRANSACTION" => ConnectorErrorType::BusinessError,
            "TRANSACTION_LIMIT_EXCEEDED" => ConnectorErrorType::UserError,
            "TRANSACTION_RECEIVING_LIMIT_EXCEEDED" => ConnectorErrorType::BusinessError,
            "TRANSACTION_REFUSED" => ConnectorErrorType::TechnicalError,
            "ORDER_ALREADY_AUTHORIZED" => ConnectorErrorType::BusinessError,
            "AUTH_CAPTURE_NOT_ENABLED" => ConnectorErrorType::BusinessError,
            "AMOUNT_CANNOT_BE_SPECIFIED" => ConnectorErrorType::BusinessError,
            "AUTHORIZATION_AMOUNT_EXCEEDED" => ConnectorErrorType::UserError,
            "AUTHORIZATION_CURRENCY_MISMATCH" => ConnectorErrorType::UserError,
            "MAX_AUTHORIZATION_COUNT_EXCEEDED" => ConnectorErrorType::BusinessError,
            "ORDER_COMPLETED_OR_VOIDED" => ConnectorErrorType::BusinessError,
            "ORDER_EXPIRED" => ConnectorErrorType::BusinessError,
            "INVALID_PICKUP_ADDRESS" => ConnectorErrorType::UserError,
            "CONSENT_NEEDED" => ConnectorErrorType::UserError,
            "COMPLIANCE_VIOLATION" => ConnectorErrorType::BusinessError,
            "REDIRECT_PAYER_FOR_ALTERNATE_FUNDING" => ConnectorErrorType::TechnicalError,
            "ORDER_ALREADY_CAPTURED" => ConnectorErrorType::UserError,
            "TRANSACTION_BLOCKED_BY_PAYEE" => ConnectorErrorType::BusinessError,
            "NOT_ENABLED_FOR_CARD_PROCESSING" => ConnectorErrorType::BusinessError,
            "PAYEE_NOT_ENABLED_FOR_CARD_PROCESSING" => ConnectorErrorType::BusinessError,
            _ => ConnectorErrorType::UnknownError,
        }
    }
}

static PAYPAL_SUPPORTED_PAYMENT_METHODS: LazyLock<SupportedPaymentMethods> = LazyLock::new(|| {
    let supported_capture_methods = vec![
        enums::CaptureMethod::Automatic,
        enums::CaptureMethod::Manual,
        enums::CaptureMethod::SequentialAutomatic,
    ];

    let supported_capture_methods_bank_redirect = vec![
        enums::CaptureMethod::Automatic,
        enums::CaptureMethod::SequentialAutomatic,
    ];

    let supported_card_network = vec![
        common_enums::CardNetwork::Mastercard,
        common_enums::CardNetwork::Visa,
        common_enums::CardNetwork::Interac,
        common_enums::CardNetwork::AmericanExpress,
        common_enums::CardNetwork::JCB,
        common_enums::CardNetwork::DinersClub,
        common_enums::CardNetwork::Discover,
        common_enums::CardNetwork::CartesBancaires,
        common_enums::CardNetwork::UnionPay,
    ];

    let mut paypal_supported_payment_methods = SupportedPaymentMethods::new();

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::Card,
        enums::PaymentMethodType::Credit,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::Supported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods.clone(),
            specific_features: Some(
                api_models::feature_matrix::PaymentMethodSpecificFeatures::Card({
                    api_models::feature_matrix::CardSpecificFeatures {
                        three_ds: common_enums::FeatureStatus::Supported,
                        no_three_ds: common_enums::FeatureStatus::Supported,
                        supported_card_networks: supported_card_network.clone(),
                    }
                }),
            ),
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::Card,
        enums::PaymentMethodType::Debit,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::Supported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods.clone(),
            specific_features: Some(
                api_models::feature_matrix::PaymentMethodSpecificFeatures::Card({
                    api_models::feature_matrix::CardSpecificFeatures {
                        three_ds: common_enums::FeatureStatus::Supported,
                        no_three_ds: common_enums::FeatureStatus::Supported,
                        supported_card_networks: supported_card_network,
                    }
                }),
            ),
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::Wallet,
        enums::PaymentMethodType::Paypal,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::Supported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods.clone(),
            specific_features: None,
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::BankRedirect,
        enums::PaymentMethodType::Eps,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods_bank_redirect.clone(),
            specific_features: None,
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::BankRedirect,
        enums::PaymentMethodType::Giropay,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods_bank_redirect.clone(),
            specific_features: None,
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::BankRedirect,
        enums::PaymentMethodType::Ideal,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods_bank_redirect.clone(),
            specific_features: None,
        },
    );

    paypal_supported_payment_methods.add(
        enums::PaymentMethod::BankRedirect,
        enums::PaymentMethodType::Sofort,
        PaymentMethodDetails {
            mandates: enums::FeatureStatus::NotSupported,
            refunds: enums::FeatureStatus::Supported,
            supported_capture_methods: supported_capture_methods_bank_redirect.clone(),
            specific_features: None,
        },
    );

    paypal_supported_payment_methods
});

static PAYPAL_CONNECTOR_INFO: ConnectorInfo = ConnectorInfo {
    display_name: "Paypal",
    description: "PayPal is a global online payment system that enables individuals and businesses to send and receive money electronically.",
    connector_type: enums::HyperswitchConnectorCategory::PaymentGateway,
    integration_status: enums::ConnectorIntegrationStatus::Live,
};

static PAYPAL_SUPPORTED_WEBHOOK_FLOWS: [enums::EventClass; 3] = [
    enums::EventClass::Payments,
    enums::EventClass::Refunds,
    enums::EventClass::Disputes,
];

fn is_bcdc_authorize(current_flow: &api::CurrentFlowInfo) -> bool {
    matches!(
        current_flow,
        api::CurrentFlowInfo::Authorize { request_data, .. }
            if paypal::is_bcdc_card_payment(request_data)
    )
}

impl WebhookRegister for Paypal {}

/// Creates a webhook for the merchant connector account through
/// `POST /v1/notifications/webhooks` (https://developer.paypal.com/docs/api/webhooks/v1/).
///
/// Webhooks belong to the REST app whose access token creates them, and PayPal allows ten per app:
/// the call uses the account's own token and neither the shared `PayPal-Request-Id` nor a partner
/// auth assertion. A provider error (`WEBHOOK_URL_ALREADY_EXISTS`,
/// `WEBHOOK_NUMBER_LIMIT_EXCEEDED`) is reported as a failed registration with PayPal's code and
/// message; nothing is listed, reused or patched.
impl
    ConnectorIntegration<
        ConnectorWebhookRegister,
        ConnectorWebhookRegisterRequest,
        ConnectorWebhookRegisterResponse,
    > for Paypal
{
    fn get_headers(
        &self,
        req: &ConnectorWebhookRegisterRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<Vec<(String, Maskable<String>)>, errors::ConnectorError> {
        let access_token = req
            .access_token
            .as_ref()
            .ok_or(errors::ConnectorError::FailedToObtainAuthType)?;
        Ok(vec![
            (
                headers::CONTENT_TYPE.to_string(),
                ConnectorWebhookRegisterType::get_content_type(self)
                    .to_string()
                    .into(),
            ),
            (
                headers::AUTHORIZATION.to_string(),
                format!("Bearer {}", access_token.token.peek()).into_masked(),
            ),
            (
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID.to_string(),
                auth_headers::PAYPAL_PARTNER_ATTRIBUTION_ID_VALUE
                    .to_string()
                    .into(),
            ),
        ])
    }

    fn get_content_type(&self) -> &'static str {
        self.common_get_content_type()
    }

    fn get_url(
        &self,
        req: &ConnectorWebhookRegisterRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<String, errors::ConnectorError> {
        Ok(req.request.base_url.to_string())
    }

    fn get_request_body(
        &self,
        req: &ConnectorWebhookRegisterRouterData,
        _connectors: &Connectors,
    ) -> CustomResult<RequestContent, errors::ConnectorError> {
        let connector_req = paypal::PaypalWebhookCreateRequest::try_from(req)?;
        Ok(RequestContent::Json(Box::new(connector_req)))
    }

    fn build_request(
        &self,
        req: &ConnectorWebhookRegisterRouterData,
        connectors: &Connectors,
    ) -> CustomResult<Option<Request>, errors::ConnectorError> {
        Ok(Some(
            RequestBuilder::new()
                .method(Method::Post)
                .url(&ConnectorWebhookRegisterType::get_url(
                    self, req, connectors,
                )?)
                .attach_default_headers()
                .headers(ConnectorWebhookRegisterType::get_headers(
                    self, req, connectors,
                )?)
                .set_body(ConnectorWebhookRegisterType::get_request_body(
                    self, req, connectors,
                )?)
                .build(),
        ))
    }

    fn handle_response(
        &self,
        data: &ConnectorWebhookRegisterRouterData,
        event_builder: Option<&mut ConnectorEvent>,
        res: Response,
    ) -> CustomResult<ConnectorWebhookRegisterRouterData, errors::ConnectorError> {
        let response: paypal::PaypalWebhookCreateResponse = res
            .response
            .parse_struct("PaypalWebhookCreateResponse")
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
        // The Webhooks API names its errors (`name`) and usually sends no `details`, which the
        // shared error builder needs for a code: report PayPal's name and message directly.
        let parsed: Result<paypal::PaypalPaymentErrorResponse, _> =
            res.response.parse_struct("Paypal ErrorResponse");
        match parsed {
            Ok(response) => {
                event_builder.map(|i| i.set_error_response_body(&response));
                router_env::logger::info!(connector_response=?response);
                Ok(ErrorResponse {
                    status_code: res.status_code,
                    code: response.name.unwrap_or_else(|| NO_ERROR_CODE.to_string()),
                    message: response.message.clone(),
                    reason: Some(response.message),
                    connector_transaction_id: response.debug_id,
                    ..ErrorResponse::default()
                })
            }
            Err(_) => self.build_error_response(res, event_builder),
        }
    }
}

impl WebhookGenerateSecret for Paypal {}
impl GenerateConnectorWebhookSecret for Paypal {}
impl
    ConnectorIntegration<
        ConnectorWebhookGenerateSecret,
        ConnectorWebhookGenerateSecretRequest,
        ConnectorWebhookGenerateSecretResponse,
    > for Paypal
{
}

impl ConnectorSpecifications for Paypal {
    // BCDC (guest card checkout) creates the order and confirms the card as two legs before the
    // settle call of Authorize. Cards without the selector keep the single ACDC call.
    fn is_order_create_flow_required(&self, current_flow: api::CurrentFlowInfo) -> bool {
        is_bcdc_authorize(&current_flow)
    }

    /// Pre-authentication runs for two PayPal calls (see `is_bcdc_pre_authenticate`):
    /// - BCDC card payments confirm the card on the order created by CreateOrder.
    /// - The Set Transaction Context (STC) call to PayPal's Risk-as-a-Service API is required for
    ///   paypal wallet payments (redirect, sdk and saved-token payments by a returning customer,
    ///   where the payment method data is `MandatePayment`) when the merchant has opted in via
    ///   `enable_stc` in the merchant connector account metadata.
    fn is_pre_authentication_flow_required(&self, current_flow: api::CurrentFlowInfo) -> bool {
        if is_bcdc_authorize(&current_flow) {
            return true;
        }
        match current_flow {
            api::CurrentFlowInfo::Authorize {
                request_data,
                connector_meta_data,
                auth_type: _,
            } => {
                // Match on payment method type so that both fresh paypal wallet
                // (PaypalRedirect / PaypalSdk) payments and returning-customer payments with a
                // saved paypal token (PaymentMethodData::MandatePayment) are covered.
                let is_paypal_pm = matches!(
                    request_data.payment_method_type,
                    Some(enums::PaymentMethodType::Paypal)
                );
                is_paypal_pm && paypal::is_stc_enabled(&connector_meta_data)
            }
            api::CurrentFlowInfo::CompleteAuthorize { .. }
            | api::CurrentFlowInfo::SetupMandate { .. }
            | api::CurrentFlowInfo::Psync { .. }
            | api::CurrentFlowInfo::UpdatePostConfirm { .. }
            | api::CurrentFlowInfo::ConnectorWebhookRegister { .. } => false,
        }
    }

    fn is_post_authentication_flow_required(&self, current_flow: api::CurrentFlowInfo) -> bool {
        match current_flow {
            api::CurrentFlowInfo::Authorize { .. } => false,
            // The liability shift check reads `payment_source.card` of the order, which a BCDC
            // order does not have (its source is the guest PayPal account).
            api::CurrentFlowInfo::CompleteAuthorize {
                request_data,
                payment_method,
                ..
            } => {
                payment_method == Some(enums::PaymentMethod::Card)
                    && !paypal::is_bcdc_complete_authorize(&request_data)
            }
            api::CurrentFlowInfo::SetupMandate { .. } => false,
            api::CurrentFlowInfo::Psync { .. } => false,
            api::CurrentFlowInfo::UpdatePostConfirm { .. } => false,
            api::CurrentFlowInfo::ConnectorWebhookRegister { .. } => false,
        }
    }

    fn get_connector_about(&self) -> Option<&'static ConnectorInfo> {
        Some(&PAYPAL_CONNECTOR_INFO)
    }

    fn get_supported_payment_methods(&self) -> Option<&'static SupportedPaymentMethods> {
        Some(&*PAYPAL_SUPPORTED_PAYMENT_METHODS)
    }

    fn get_supported_webhook_flows(&self) -> Option<&'static [enums::EventClass]> {
        Some(&PAYPAL_SUPPORTED_WEBHOOK_FLOWS)
    }

    /// One webhook per account, created at PayPal's Webhooks API.
    fn get_webhook_registration_plan(
        &self,
        scope: &Scope,
        connectors: &Connectors,
    ) -> CustomResult<Vec<(ScopeIdentifier, String)>, errors::ConnectorError> {
        match scope {
            Scope::NotSpecific => Ok(vec![(
                ScopeIdentifier::NotSpecific,
                format!("{}v1/notifications/webhooks", self.base_url(connectors)),
            )]),
            Scope::PaymentMethodTypes(_) | Scope::EventTypes(_) => {
                Err(errors::ConnectorError::NotSupported {
                    message: "Scope type not supported".to_string(),
                    connector: "Paypal".into(),
                })?
            }
        }
    }
    fn is_sdk_client_token_generation_enabled(&self) -> bool {
        true
    }
    fn supported_payment_method_types_for_sdk_client_token_generation(
        &self,
    ) -> Vec<enums::PaymentMethodType> {
        vec![enums::PaymentMethodType::Paypal]
    }
}

#[cfg(test)]
mod pre_authenticate_error_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn pre_authenticate_error(body: &str) -> ErrorResponse {
        <Paypal as ConnectorIntegration<
            PreAuthenticate,
            PaymentsPreAuthenticateData,
            PaymentsResponseData,
        >>::get_error_response(
            Paypal::new(),
            Response {
                headers: None,
                response: bytes::Bytes::from(body.to_owned()),
                status_code: 422,
            },
            None,
        )
        .expect("the error body must be read, not fail the flow")
    }

    // BCDC's confirm-guest-payment answers with the orders error envelope.
    #[test]
    fn an_orders_error_is_read() {
        let error = pre_authenticate_error(
            r#"{"name":"UNPROCESSABLE_ENTITY","message":"The requested action could not be performed.","debug_id":"d1","details":[{"issue":"CARD_EXPIRED","description":"The card is expired."}]}"#,
        );
        assert_eq!(error.status_code, 422);
        assert_eq!(error.code, "CARD_EXPIRED");
    }

    // Upstream's STC call can answer without `details[].description`, which the orders
    // parser requires: the payments parser reads it instead of failing the payment.
    #[test]
    fn an_error_without_detail_descriptions_is_read() {
        let error = pre_authenticate_error(
            r#"{"name":"INVALID_REQUEST","message":"Request is not well-formed.","debug_id":"d2","details":[{"issue":"MISSING_REQUIRED_PARAMETER"}]}"#,
        );
        assert_eq!(error.status_code, 422);
    }
}

#[cfg(test)]
mod external_refund_tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use api_models::webhooks::{ObjectReferenceId, RefundIdType};
    use serde_json::json;

    use super::*;

    const BASE: &str = "https://api-m.sandbox.paypal.com/";
    const ORDER_ID: &str = "5O190127TN364715T";

    fn meta(flow: transformers::PaypalPaymentIntent) -> PaypalMeta {
        PaypalMeta {
            authorize_id: Some("AUTH1".to_string()),
            capture_id: Some("CAP1".to_string()),
            incremental_authorization_id: None,
            psync_flow: flow,
            next_action: None,
            order_id: None,
            card_flow: None,
        }
    }

    fn url(
        payment_method: enums::PaymentMethod,
        status: enums::AttemptStatus,
        id: &ResponseId,
        flow: transformers::PaypalPaymentIntent,
    ) -> String {
        psync_url(BASE, payment_method, status, id, meta(flow)).unwrap()
    }

    fn order_id() -> ResponseId {
        ResponseId::ConnectorTransactionId(ORDER_ID.to_string())
    }

    fn orders_url() -> String {
        format!("{BASE}v2/checkout/orders/{ORDER_ID}")
    }

    #[test]
    fn settled_card_attempts_sync_through_the_orders_endpoint() {
        use transformers::PaypalPaymentIntent::{Authenticate, Authorize, Capture};
        for status in [
            enums::AttemptStatus::Charged,
            enums::AttemptStatus::PartialCharged,
        ] {
            for flow in [Capture, Authorize, Authenticate] {
                assert_eq!(
                    url(enums::PaymentMethod::Card, status, &order_id(), flow),
                    orders_url()
                );
            }
        }
    }

    #[test]
    fn non_settled_attempts_keep_their_url() {
        use transformers::PaypalPaymentIntent::{Authenticate, Authorize, Capture};
        for status in [
            enums::AttemptStatus::Authorized,
            enums::AttemptStatus::Pending,
            enums::AttemptStatus::AuthenticationPending,
            enums::AttemptStatus::Voided,
            enums::AttemptStatus::Failure,
        ] {
            assert_eq!(
                url(enums::PaymentMethod::Card, status, &order_id(), Capture),
                format!("{BASE}v2/payments/captures/CAP1")
            );
            assert_eq!(
                url(enums::PaymentMethod::Card, status, &order_id(), Authorize),
                format!("{BASE}v2/payments/authorizations/AUTH1")
            );
            assert_eq!(
                url(
                    enums::PaymentMethod::Card,
                    status,
                    &order_id(),
                    Authenticate
                ),
                orders_url()
            );
        }
    }

    #[test]
    fn a_settled_attempt_without_an_order_id_keeps_its_url() {
        assert_eq!(
            url(
                enums::PaymentMethod::Card,
                enums::AttemptStatus::Charged,
                &ResponseId::NoResponseId,
                transformers::PaypalPaymentIntent::Capture
            ),
            format!("{BASE}v2/payments/captures/CAP1")
        );
    }

    #[test]
    fn wallet_and_bank_redirect_always_use_the_orders_endpoint() {
        for payment_method in [
            enums::PaymentMethod::Wallet,
            enums::PaymentMethod::BankRedirect,
        ] {
            for status in [
                enums::AttemptStatus::Charged,
                enums::AttemptStatus::Authorized,
                enums::AttemptStatus::Pending,
            ] {
                assert_eq!(
                    url(
                        payment_method,
                        status,
                        &order_id(),
                        transformers::PaypalPaymentIntent::Capture
                    ),
                    orders_url()
                );
            }
        }
    }

    fn details<'a>(
        headers: &'a actix_web::http::header::HeaderMap,
        body: &'a [u8],
    ) -> IncomingWebhookRequestDetails<'a> {
        IncomingWebhookRequestDetails {
            method: actix_web::http::Method::POST,
            uri: "/webhooks/paypal".parse().expect("valid test uri"),
            headers,
            body,
            query_params: String::new(),
        }
    }

    /// `PAYMENT.CAPTURE.REFUNDED` as PayPal documents it: the refund resource carries the
    /// capture only as `links[rel=up]`, no `supplementary_data` and no order id.
    fn refund_webhook() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": "WH-1",
            "event_version": "1.0",
            "create_time": "2026-09-30T10:00:00.000Z",
            "resource_type": "refund",
            "event_type": "PAYMENT.CAPTURE.REFUNDED",
            "resource": {
                "seller_payable_breakdown": {
                    "gross_amount": {"currency_code": "USD", "value": "25.00"},
                    "paypal_fee": {"currency_code": "USD", "value": "0.00"},
                    "net_amount": {"currency_code": "USD", "value": "25.00"},
                    "total_refunded_amount": {"currency_code": "USD", "value": "25.00"}
                },
                "amount": {"currency_code": "USD", "value": "25.00"},
                "update_time": "2026-09-30T10:00:00-07:00",
                "create_time": "2026-09-30T10:00:00-07:00",
                "links": [
                    {"href": "https://api.paypal.com/v2/payments/refunds/1JU08902781691411", "rel": "self", "method": "GET"},
                    {"href": "https://api.paypal.com/v2/payments/captures/3C679366HH908993F", "rel": "up", "method": "GET"}
                ],
                "id": "1JU08902781691411",
                "status": "COMPLETED"
            }
        }))
        .unwrap()
    }

    /// `PAYMENT.CAPTURE.REFUNDED` as the PayPal sandbox delivered it on 2026-10-10 for a refund
    /// made directly on PayPal (not through Hyperswitch) of an order Hyperswitch created: PayPal
    /// copied the order's `invoice_id`, the attempt id, into the refund. Payer ids replaced.
    fn refund_webhook_with_invoice(event_type: &str, invoice_id: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": "WH-4",
            "event_version": "1.0",
            "create_time": "2026-10-10T23:05:03.000Z",
            "resource_type": "refund",
            "event_type": event_type,
            "resource": {
                "seller_payable_breakdown": {
                    "gross_amount": {"currency_code": "USD", "value": "3.00"},
                    "paypal_fee": {"currency_code": "USD", "value": "0.16"},
                    "net_amount": {"currency_code": "USD", "value": "2.84"},
                    "total_refunded_amount": {"currency_code": "USD", "value": "3.00"}
                },
                "amount": {"currency_code": "USD", "value": "3.00"},
                "update_time": "2026-10-10T16:05:00-07:00",
                "create_time": "2026-10-10T16:05:00-07:00",
                "invoice_id": invoice_id,
                "links": [
                    {"href": "https://api.sandbox.paypal.com/v2/payments/refunds/9KJ83635H5468162Y", "rel": "self", "method": "GET"},
                    {"href": "https://api.sandbox.paypal.com/v2/payments/captures/8NY61349TJ569970L", "rel": "up", "method": "GET"}
                ],
                "id": "9KJ83635H5468162Y",
                "payer": {"email_address": "merchant@business.example.com", "merchant_id": "MERCHANT1"},
                "status": "COMPLETED"
            }
        }))
        .unwrap()
    }

    fn reference_and_event_of(
        body: &[u8],
    ) -> (
        ObjectReferenceId,
        api_models::webhooks::IncomingWebhookEvent,
    ) {
        let headers = actix_web::http::header::HeaderMap::new();
        let request = details(&headers, body);
        (
            Paypal::new()
                .get_webhook_object_reference_id(&request)
                .unwrap(),
            Paypal::new()
                .get_webhook_event_type(&request, None)
                .unwrap(),
        )
    }

    #[test]
    fn a_refund_webhook_naming_its_attempt_syncs_the_parent_payment() {
        let (reference, event) = reference_and_event_of(&refund_webhook_with_invoice(
            "PAYMENT.CAPTURE.REFUNDED",
            "pay_0e5ZlR73kFaoVVOKTb40_1",
        ));
        assert!(matches!(
            reference,
            ObjectReferenceId::PaymentId(api_models::payments::PaymentIdType::PaymentAttemptId(ref id))
                if id == "pay_0e5ZlR73kFaoVVOKTb40_1"
        ));
        // Lands in the payments webhook flow (a payment sync), not in the refunds one.
        assert_eq!(
            event,
            api_models::webhooks::IncomingWebhookEvent::PaymentIntentProcessing
        );
        assert_eq!(
            api_models::webhooks::WebhookFlow::from(event),
            api_models::webhooks::WebhookFlow::Payment
        );
    }

    #[test]
    fn refund_webhooks_without_an_invoice_keep_the_refund_id_routing() {
        let (reference, event) = reference_and_event_of(&refund_webhook());
        assert!(matches!(
            reference,
            ObjectReferenceId::RefundId(RefundIdType::ConnectorRefundId(ref id))
                if id == "1JU08902781691411"
        ));
        assert_eq!(
            event,
            api_models::webhooks::IncomingWebhookEvent::RefundSuccess
        );
    }

    #[test]
    fn refund_webhooks_whose_invoice_is_not_an_attempt_id_keep_the_refund_id_routing() {
        for invoice_id in [
            // Client-side SDK orders created by the merchant: `<reservation>-<attempt>`.
            "4821-1",
            // `payment_id_as_connector_request_id`: the bare payment id.
            "pay_0e5ZlR73kFaoVVOKTb40",
            "INV_",
            "_1",
            "",
        ] {
            let (reference, event) = reference_and_event_of(&refund_webhook_with_invoice(
                "PAYMENT.CAPTURE.REFUNDED",
                invoice_id,
            ));
            assert!(
                matches!(
                    reference,
                    ObjectReferenceId::RefundId(RefundIdType::ConnectorRefundId(ref id))
                        if id == "9KJ83635H5468162Y"
                ),
                "invoice {invoice_id:?}"
            );
            assert_eq!(
                event,
                api_models::webhooks::IncomingWebhookEvent::RefundSuccess,
                "invoice {invoice_id:?}"
            );
        }
    }

    #[test]
    fn only_capture_refunded_events_are_routed_to_the_parent_payment() {
        // An event this connector does not handle keeps the refund-id routing (no payment
        // lookup) and stays unsupported, whatever its invoice id.
        let (reference, event) = reference_and_event_of(&refund_webhook_with_invoice(
            "PAYMENT.CAPTURE.REVERSED",
            "pay_0e5ZlR73kFaoVVOKTb40_1",
        ));
        assert!(matches!(reference, ObjectReferenceId::RefundId(_)));
        assert_eq!(
            event,
            api_models::webhooks::IncomingWebhookEvent::EventNotSupported
        );
    }

    #[test]
    fn dispute_webhooks_resolve_by_the_invoice_number_when_paypal_sends_it() {
        let headers = actix_web::http::header::HeaderMap::new();
        let body = serde_json::to_vec(&json!({
            "id": "WH-3",
            "event_type": "CUSTOMER.DISPUTE.CREATED",
            "resource": {
                "dispute_id": "PP-D-27804",
                "disputed_transactions": [{
                    "seller_transaction_id": "3C679366HH908993F",
                    "invoice_number": "pay_7XKpQ1wGqVzM3_1"
                }],
                "dispute_amount": {"currency_code": "USD", "value": "10.00"},
                "dispute_life_cycle_stage": "CHARGEBACK",
                "status": "OPEN",
                "reason": "MERCHANDISE_OR_SERVICE_NOT_RECEIVED"
            }
        }))
        .unwrap();
        let request = details(&headers, &body);
        let reference = Paypal::new()
            .get_webhook_object_reference_id(&request)
            .unwrap();
        assert!(matches!(
            reference,
            ObjectReferenceId::PaymentId(api_models::payments::PaymentIdType::PaymentAttemptId(ref id))
                if id == "pay_7XKpQ1wGqVzM3_1"
        ));
    }

    #[test]
    fn dispute_webhooks_still_resolve_by_the_seller_transaction() {
        let headers = actix_web::http::header::HeaderMap::new();
        let body = serde_json::to_vec(&json!({
            "id": "WH-2",
            "event_type": "CUSTOMER.DISPUTE.CREATED",
            "resource": {
                "dispute_id": "PP-D-27803",
                "disputed_transactions": [{"seller_transaction_id": "3C679366HH908993F"}],
                "dispute_amount": {"currency_code": "USD", "value": "10.00"},
                "dispute_life_cycle_stage": "CHARGEBACK",
                "status": "OPEN",
                "reason": "MERCHANDISE_OR_SERVICE_NOT_RECEIVED"
            }
        }))
        .unwrap();
        let request = details(&headers, &body);
        let reference = Paypal::new()
            .get_webhook_object_reference_id(&request)
            .unwrap();
        assert!(matches!(
            reference,
            ObjectReferenceId::PaymentId(api_models::payments::PaymentIdType::ConnectorTransactionId(ref id))
                if id == "3C679366HH908993F"
        ));
        assert_eq!(
            Paypal::new()
                .get_webhook_event_type(&request, None)
                .unwrap(),
            api_models::webhooks::IncomingWebhookEvent::DisputeOpened
        );
        let payload = Paypal::new().get_dispute_details(&request, None).unwrap();
        assert_eq!(payload.connector_dispute_id, "PP-D-27803");
        assert_eq!(payload.currency, enums::Currency::USD);
    }
}

#[cfg(test)]
mod dispute_webhook_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use api_models::webhooks::{IncomingWebhookEvent, ObjectReferenceId};
    use serde_json::{json, Value};

    use super::*;

    fn details<'a>(
        headers: &'a actix_web::http::header::HeaderMap,
        body: &'a [u8],
    ) -> IncomingWebhookRequestDetails<'a> {
        IncomingWebhookRequestDetails {
            method: actix_web::http::Method::POST,
            uri: "/webhooks/paypal".parse().expect("valid test uri"),
            headers,
            body,
            query_params: String::new(),
        }
    }

    /// A dispute webhook shaped like PayPal's samples: the dispute is the `resource`, and a
    /// resolved one carries its outcome at `resource.dispute_outcome.outcome_code`.
    fn dispute_webhook(event_type: &str, resource_fields: Value) -> Vec<u8> {
        let mut resource = json!({
            "dispute_id": "PP-D-21540",
            "create_time": "2026-11-20T13:35:44.000Z",
            "update_time": "2026-11-22T09:10:02.000Z",
            "disputed_transactions": [{
                "seller_transaction_id": "00D10444LD479031K",
                "invoice_number": "pay_7XKpQ1wGqVzM3_1",
                "seller_protection_eligible": true
            }],
            "reason": "MERCHANDISE_OR_SERVICE_NOT_RECEIVED",
            "dispute_channel": "INTERNAL",
            "dispute_amount": {"currency_code": "USD", "value": "120.50"},
            "dispute_life_cycle_stage": "CHARGEBACK",
            "status": "OPEN",
            "links": [{
                "href": "https://api-m.sandbox.paypal.com/v1/customer/disputes/PP-D-21540",
                "rel": "self",
                "method": "GET"
            }]
        });
        if let (Some(resource), Some(fields)) =
            (resource.as_object_mut(), resource_fields.as_object())
        {
            for (key, value) in fields {
                resource.insert(key.clone(), value.clone());
            }
        }
        serde_json::to_vec(&json!({
            "id": "WH-4M0448861G563140B-9EX36365822141321",
            "create_time": "2026-11-22T09:10:05.000Z",
            "resource_type": "dispute",
            "event_type": event_type,
            "summary": "A dispute was updated with case # PP-D-21540",
            "resource": resource,
            "event_version": "1.0"
        }))
        .unwrap()
    }

    fn event_of(body: &[u8]) -> IncomingWebhookEvent {
        let headers = actix_web::http::header::HeaderMap::new();
        Paypal::new()
            .get_webhook_event_type(&details(&headers, body), None)
            .unwrap()
    }

    fn dispute_details_of(body: &[u8]) -> disputes::DisputePayload {
        let headers = actix_web::http::header::HeaderMap::new();
        Paypal::new()
            .get_dispute_details(&details(&headers, body), None)
            .unwrap()
    }

    fn resolved_with(outcome_code: &str) -> Vec<u8> {
        dispute_webhook(
            "CUSTOMER.DISPUTE.RESOLVED",
            json!({
                "status": "RESOLVED",
                "dispute_outcome": {
                    "outcome_code": outcome_code,
                    "amount_refunded": {"currency_code": "USD", "value": "120.50"}
                }
            }),
        )
    }

    #[test]
    fn resolved_disputes_read_the_outcome_from_the_resource() {
        for (outcome_code, expected) in [
            ("RESOLVED_BUYER_FAVOUR", IncomingWebhookEvent::DisputeLost),
            ("RESOLVED_SELLER_FAVOUR", IncomingWebhookEvent::DisputeWon),
            ("CANCELED_BY_BUYER", IncomingWebhookEvent::DisputeCancelled),
            // Deprecated aliases of RESOLVED_BUYER_FAVOUR / RESOLVED_SELLER_FAVOUR.
            ("ACCEPTED", IncomingWebhookEvent::DisputeLost),
            ("DENIED", IncomingWebhookEvent::DisputeWon),
            // Closed without a decision because a new dispute replaced it.
            ("NONE", IncomingWebhookEvent::DisputeCancelled),
            // PayPal paid out to "the merchant or customer": neither won nor lost follows.
            (
                "RESOLVED_WITH_PAYOUT",
                IncomingWebhookEvent::EventNotSupported,
            ),
            ("A_FUTURE_OUTCOME", IncomingWebhookEvent::EventNotSupported),
        ] {
            assert_eq!(
                event_of(&resolved_with(outcome_code)),
                expected,
                "outcome {outcome_code}"
            );
        }
    }

    #[test]
    fn a_resolved_dispute_keeps_its_details_and_payment_reference() {
        let body = resolved_with("RESOLVED_BUYER_FAVOUR");
        let payload = dispute_details_of(&body);
        assert_eq!(payload.connector_dispute_id, "PP-D-21540");
        assert_eq!(payload.connector_status, "Resolved");
        assert_eq!(payload.currency, enums::Currency::USD);
        assert_eq!(payload.amount.to_string(), "12050");
        assert_eq!(payload.dispute_stage, enums::DisputeStage::Dispute);
        assert!(payload.created_at.is_some());
        assert!(payload.updated_at.is_some());

        let headers = actix_web::http::header::HeaderMap::new();
        let reference = Paypal::new()
            .get_webhook_object_reference_id(&details(&headers, &body))
            .unwrap();
        assert!(matches!(
            reference,
            ObjectReferenceId::PaymentId(api_models::payments::PaymentIdType::PaymentAttemptId(ref id))
                if id == "pay_7XKpQ1wGqVzM3_1"
        ));
    }

    #[test]
    fn a_resolved_dispute_without_an_outcome_is_acknowledged_but_not_processed() {
        let body = dispute_webhook("CUSTOMER.DISPUTE.RESOLVED", json!({"status": "RESOLVED"}));
        assert_eq!(event_of(&body), IncomingWebhookEvent::EventNotSupported);
        let body = dispute_webhook(
            "CUSTOMER.DISPUTE.RESOLVED",
            json!({"status": "RESOLVED", "dispute_outcome": {}}),
        );
        assert_eq!(event_of(&body), IncomingWebhookEvent::EventNotSupported);
    }

    #[test]
    fn updated_disputes_follow_the_resource_status() {
        for (status, expected) in [
            ("OPEN", IncomingWebhookEvent::DisputeOpened),
            (
                "WAITING_FOR_SELLER_RESPONSE",
                IncomingWebhookEvent::DisputeOpened,
            ),
            (
                "WAITING_FOR_BUYER_RESPONSE",
                IncomingWebhookEvent::DisputeOpened,
            ),
            // PayPal can send UNDER_REVIEW back to WAITING_FOR_*_RESPONSE, so it stays open.
            ("UNDER_REVIEW", IncomingWebhookEvent::DisputeOpened),
            ("OTHER", IncomingWebhookEvent::DisputeOpened),
            ("A_FUTURE_STATUS", IncomingWebhookEvent::EventNotSupported),
        ] {
            let body = dispute_webhook("CUSTOMER.DISPUTE.UPDATED", json!({"status": status}));
            assert_eq!(event_of(&body), expected, "status {status}");
        }
    }

    #[test]
    fn an_updated_dispute_that_is_resolved_takes_its_outcome() {
        let body = dispute_webhook(
            "CUSTOMER.DISPUTE.UPDATED",
            json!({
                "status": "RESOLVED",
                "dispute_outcome": {"outcome_code": "RESOLVED_SELLER_FAVOUR"}
            }),
        );
        assert_eq!(event_of(&body), IncomingWebhookEvent::DisputeWon);
        let body = dispute_webhook("CUSTOMER.DISPUTE.UPDATED", json!({"status": "RESOLVED"}));
        assert_eq!(event_of(&body), IncomingWebhookEvent::EventNotSupported);
    }

    #[test]
    fn an_updated_dispute_records_its_status_and_stage() {
        let payload = dispute_details_of(&dispute_webhook(
            "CUSTOMER.DISPUTE.UPDATED",
            json!({"status": "UNDER_REVIEW", "dispute_life_cycle_stage": "INQUIRY"}),
        ));
        assert_eq!(payload.connector_status, "UnderReview");
        assert_eq!(payload.dispute_stage, enums::DisputeStage::PreDispute);
        assert_eq!(payload.connector_dispute_id, "PP-D-21540");
    }

    #[test]
    fn a_risk_dispute_opens_a_dispute() {
        let body = dispute_webhook(
            "RISK.DISPUTE.CREATED",
            json!({
                "reason": "UNAUTHORISED",
                "dispute_channel": "EXTERNAL",
                "status": "WAITING_FOR_SELLER_RESPONSE"
            }),
        );
        assert_eq!(event_of(&body), IncomingWebhookEvent::DisputeOpened);
        let payload = dispute_details_of(&body);
        assert_eq!(payload.connector_dispute_id, "PP-D-21540");
        assert_eq!(payload.connector_reason.as_deref(), Some("UNAUTHORISED"));
    }

    #[test]
    fn a_created_dispute_still_opens_a_dispute() {
        let body = dispute_webhook("CUSTOMER.DISPUTE.CREATED", json!({}));
        assert_eq!(event_of(&body), IncomingWebhookEvent::DisputeOpened);
        assert_eq!(dispute_details_of(&body).connector_status, "Open");
    }

    #[test]
    fn payment_events_keep_their_mapping() {
        for (event_type, expected) in [
            (
                "CHECKOUT.ORDER.COMPLETED",
                IncomingWebhookEvent::PaymentIntentSuccess,
            ),
            (
                "PAYMENT.CAPTURE.COMPLETED",
                IncomingWebhookEvent::PaymentIntentSuccess,
            ),
            (
                "PAYMENT.CAPTURE.PENDING",
                IncomingWebhookEvent::PaymentIntentProcessing,
            ),
            (
                "PAYMENT.CAPTURE.DECLINED",
                IncomingWebhookEvent::PaymentIntentFailure,
            ),
            (
                "CHECKOUT.ORDER.APPROVED",
                IncomingWebhookEvent::EventNotSupported,
            ),
            (
                "PAYMENT.AUTHORIZATION.VOIDED",
                IncomingWebhookEvent::EventNotSupported,
            ),
            ("SOMETHING.NEW", IncomingWebhookEvent::EventNotSupported),
        ] {
            let body = serde_json::to_vec(&json!({
                "id": "WH-1",
                "event_type": event_type,
                "resource": {"id": "5O190127TN364715T"}
            }))
            .unwrap();
            assert_eq!(event_of(&body), expected, "event {event_type}");
        }
    }
}
