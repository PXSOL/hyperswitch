use std::sync::Arc;

use error_stack::Report;
use hyperswitch_domain_models::{
    payment_method_data::{CardRedirectData, PaymentMethodData},
    router_response_types::RedirectForm,
};
use hyperswitch_masking::{PeekInterface, Secret};
use router::{
    configs::settings::Settings,
    connector::webpay::transformers::{buy_order_from_attempt_id, is_valid_buy_order},
    core::{errors::ConnectorError, payments},
    db::StorageImpl,
    routes, services,
    types::{self, api, storage::enums},
};
use test_utils::connector_auth;
use tokio::sync::oneshot;

use crate::utils::{self, Connector as _, ConnectorActions};

#[derive(Clone, Copy)]
struct WebpayTest;
impl ConnectorActions for WebpayTest {}
impl utils::Connector for WebpayTest {
    fn get_data(&self) -> api::ConnectorData {
        use router::connector::Webpay;
        utils::construct_connector_data_old(
            Box::new(Webpay::new()),
            types::Connector::Webpay,
            api::GetToken::Connector,
            None,
        )
    }

    fn get_auth_token(&self) -> types::ConnectorAuthType {
        utils::to_connector_auth_type(
            connector_auth::ConnectorAuthentication::new()
                .webpay
                .expect("Missing connector authentication configuration")
                .into(),
        )
    }

    fn get_name(&self) -> String {
        "webpay".to_string()
    }
}

static CONNECTOR: WebpayTest = WebpayTest {};

/// Authorize against Transbank's INTEGRATION environment. The shared harness
/// (`ConnectorActions::make_payment`) leaves `test_mode` unset, which this connector treats as
/// production, and uses a UUID as the connector request reference, which is longer than a
/// Webpay `buy_order`; both are set here the way the router sets them for a test-mode account.
async fn authorize_on_integration(
    payment_data: types::PaymentsAuthorizeData,
) -> Result<types::PaymentsAuthorizeRouterData, Report<ConnectorError>> {
    let mut request: types::PaymentsAuthorizeRouterData =
        CONNECTOR.generate_data(payment_data, None);
    request.test_mode = Some(true);
    request.connector_request_reference_id = buy_order_from_attempt_id(&request.attempt_id);
    assert!(is_valid_buy_order(&request.connector_request_reference_id));

    let conf = Settings::new().unwrap();
    let tx: oneshot::Sender<()> = oneshot::channel().0;
    let app_state = Box::pin(routes::AppState::with_storage(
        conf,
        StorageImpl::PostgresqlTest,
        tx,
        Box::new(services::MockApiClient),
        env!("CARGO_PKG_NAME"),
    ))
    .await;
    let state = Arc::new(app_state)
        .get_session_state(
            &common_utils::id_type::TenantId::try_from_string("public".to_string()).unwrap(),
            None,
            || {},
        )
        .unwrap();
    let integration = CONNECTOR.get_data().connector.get_connector_integration();
    services::api::execute_connector_processing_step(
        &state,
        integration,
        &request,
        payments::CallConnectorAction::Trigger,
        None,
        None,
    )
    .await
}

// Authorize creates the transaction on Transbank's integration environment and returns the
// form that sends the buyer to Webpay's page. The rest of the flow (paying on that page, the
// commit, refunds) needs a browser and the router's redirect handling, so the template's
// capture/void/sync tests are intentionally omitted.
#[actix_web::test]
#[ignore = "needs Webpay integration credentials in sample_auth.toml"]
async fn should_create_a_transaction_and_redirect_to_webpay() {
    let authorize_response = authorize_on_integration(types::PaymentsAuthorizeData {
        payment_method_data: PaymentMethodData::CardRedirect(CardRedirectData::CardRedirect {}),
        currency: enums::Currency::CLP,
        amount: 1000,
        minor_amount: types::MinorUnit::new(1000),
        confirm: true,
        capture_method: Some(enums::CaptureMethod::Automatic),
        complete_authorize_url: Some(Secret::new(
            "https://hyperswitch.io/payments/pay_1/merchant_1/redirect/complete/webpay".to_string(),
        )),
        ..utils::PaymentAuthorizeType::default().0
    })
    .await
    .unwrap();

    assert_eq!(
        authorize_response.status,
        enums::AttemptStatus::AuthenticationPending
    );

    match authorize_response
        .response
        .expect("Webpay must return a TransactionResponse")
    {
        types::PaymentsResponseData::TransactionResponse {
            redirection_data, ..
        } => match *redirection_data {
            Some(RedirectForm::Form {
                endpoint,
                form_fields,
                ..
            }) => {
                // Transbank's integration page, never production (webpay3g.transbank.cl).
                assert!(endpoint
                    .peek()
                    .starts_with("https://webpay3gint.transbank.cl/"));
                assert!(form_fields.contains_key("token_ws"));
            }
            other => panic!("expected a RedirectForm::Form, got {other:?}"),
        },
        other => panic!("expected a TransactionResponse, got {other:?}"),
    }
}
