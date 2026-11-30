use hyperswitch_domain_models::{
    payment_method_data::{CardRedirectData, PaymentMethodData},
    router_response_types::RedirectForm,
};
use hyperswitch_masking::{PeekInterface, Secret};
use router::types::{self, api, storage::enums};
use test_utils::connector_auth;

use crate::utils::{self, ConnectorActions};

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

// Authorize creates the transaction on Transbank's integration environment and returns the
// form that sends the buyer to Webpay's page. The rest of the flow (paying on that page, the
// commit, refunds) needs a browser and the router's redirect handling, so the template's
// capture/void/sync tests are intentionally omitted.
#[actix_web::test]
#[ignore = "needs Webpay integration credentials in sample_auth.toml"]
async fn should_create_a_transaction_and_redirect_to_webpay() {
    let authorize_response = CONNECTOR
        .make_payment(
            Some(types::PaymentsAuthorizeData {
                payment_method_data: PaymentMethodData::CardRedirect(
                    CardRedirectData::CardRedirect {},
                ),
                currency: enums::Currency::CLP,
                amount: 1000,
                minor_amount: types::MinorUnit::new(1000),
                complete_authorize_url: Some(Secret::new(
                    "https://hyperswitch.io/payments/pay_1/merchant_1/redirect/complete/webpay"
                        .to_string(),
                )),
                ..utils::PaymentAuthorizeType::default().0
            }),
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
                assert!(endpoint.peek().contains("transbank.cl"));
                assert!(form_fields.contains_key("token_ws"));
            }
            other => panic!("expected a RedirectForm::Form, got {other:?}"),
        },
        other => panic!("expected a TransactionResponse, got {other:?}"),
    }
}
