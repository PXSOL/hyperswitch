use std::sync::Arc;

use hyperswitch_domain_models::{
    payment_method_data::{PaymentMethodData, WalletData},
    router_response_types::RedirectForm,
};
use hyperswitch_masking::{PeekInterface, Secret};
use router::{
    configs::settings::Settings,
    core::payments,
    db::StorageImpl,
    routes, services,
    types::{self, api, storage::enums},
};
use test_utils::connector_auth;
use tokio::sync::oneshot;

use crate::utils::{self, Connector as _, ConnectorActions};

#[derive(Clone, Copy)]
struct NaveTest;
impl ConnectorActions for NaveTest {}
impl utils::Connector for NaveTest {
    fn get_data(&self) -> api::ConnectorData {
        use router::connector::Nave;
        utils::construct_connector_data_old(
            Box::new(Nave::new()),
            types::Connector::Nave,
            api::GetToken::Connector,
            None,
        )
    }

    fn get_auth_token(&self) -> types::ConnectorAuthType {
        utils::to_connector_auth_type(
            connector_auth::ConnectorAuthentication::new()
                .nave
                .expect("Missing connector authentication configuration")
                .into(),
        )
    }

    fn get_name(&self) -> String {
        "nave".to_string()
    }
}

static CONNECTOR: NaveTest = NaveTest {};

async fn session_state() -> routes::SessionState {
    let tx: oneshot::Sender<()> = oneshot::channel().0;
    let app_state = Box::pin(routes::AppState::with_storage(
        Settings::new().unwrap(),
        StorageImpl::PostgresqlTest,
        tx,
        Box::new(services::MockApiClient),
        env!("CARGO_PKG_NAME"),
    ))
    .await;
    Arc::new(app_state)
        .get_session_state(
            &common_utils::id_type::TenantId::try_from_string("public".to_string()).unwrap(),
            None,
            || {},
        )
        .unwrap()
}

// The access token and the checkout are asked for here the way the router does it for an account
// in test mode: the shared harness fetches no token, leaves `test_mode` unset (production for
// this connector) and sends no account metadata. Paying the checkout needs a browser, so the
// template's capture, refund and sync tests are intentionally omitted.
#[actix_web::test]
#[ignore = "needs Nave sandbox credentials in sample_auth.toml and NAVE_POS_ID in the environment"]
async fn should_create_a_checkout_on_the_sandbox() {
    let pos_id = std::env::var("NAVE_POS_ID").expect("NAVE_POS_ID");
    let state = session_state().await;

    let mut request: types::PaymentsAuthorizeRouterData = CONNECTOR.generate_data(
        types::PaymentsAuthorizeData {
            payment_method_data: PaymentMethodData::Wallet(WalletData::NaveCheckout {}),
            currency: enums::Currency::ARS,
            amount: 1500,
            minor_amount: types::MinorUnit::new(1500),
            capture_method: Some(enums::CaptureMethod::Automatic),
            router_return_url: Some(Secret::new("https://hyperswitch.io/return".to_string())),
            ..utils::PaymentAuthorizeType::default().0
        },
        None,
    );
    request.test_mode = Some(true);
    request.connector_meta_data = Some(Secret::new(serde_json::json!({ "pos_id": pos_id })));

    let token_request: types::AccessTokenRequestData =
        request.connector_auth_type.clone().try_into().unwrap();
    let mut token_data: types::RefreshTokenRouterData =
        CONNECTOR.generate_data(token_request, None);
    token_data.test_mode = Some(true);
    let token = services::api::execute_connector_processing_step(
        &state,
        CONNECTOR.get_data().connector.get_connector_integration(),
        &token_data,
        payments::CallConnectorAction::Trigger,
        None,
        None,
    )
    .await
    .unwrap()
    .response
    .expect("Nave must issue an access token");
    request.access_token = Some(token);

    let authorize_response = services::api::execute_connector_processing_step(
        &state,
        CONNECTOR.get_data().connector.get_connector_integration(),
        &request,
        payments::CallConnectorAction::Trigger,
        None,
        None,
    )
    .await
    .unwrap();

    assert_eq!(
        authorize_response.status,
        enums::AttemptStatus::AuthenticationPending
    );
    match authorize_response
        .response
        .expect("Nave must return a TransactionResponse")
    {
        types::PaymentsResponseData::TransactionResponse {
            redirection_data, ..
        } => match *redirection_data {
            Some(RedirectForm::Form { endpoint, .. }) => {
                assert!(endpoint.peek().starts_with("https://"));
            }
            other => panic!("expected a RedirectForm::Form, got {other:?}"),
        },
        other => panic!("expected a TransactionResponse, got {other:?}"),
    }
}
