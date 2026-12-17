use api_models::merchant_connector_webhook_management::{
    ScopeIdentifier, WebhookRegistrationError, WebhookRegistrationResult,
};
use hyperswitch_masking::Secret;

use crate::router_data::ErrorResponse;

#[derive(Debug, Clone)]
pub struct ConnectorWebhookRegisterResponse {
    /// The scope identifier this response is for.
    pub identifier: ScopeIdentifier,
    /// Status of the registration.
    pub status: common_enums::WebhookRegistrationStatus,
    /// Connector-generated webhook ID, if successful.
    pub connector_webhook_id: Option<String>,
    /// Error code, if the registration failed.
    pub error_code: Option<String>,
    /// Error message, if the registration failed.
    pub error_message: Option<String>,
    pub metadata: Option<common_utils::pii::SecretSerdeValue>,
    /// The secret the connector verifies this webhook with, when the registration call itself
    /// returns it (Stripe's `whsec_` signing secret, PayPal's webhook id). It is persisted only
    /// as the merchant connector account's `merchant_secret`: it is never part of the
    /// registration result, the account metadata or any API response.
    pub webhook_secret: Option<Secret<String>>,
}

/// What one webhook registration call leaves behind, split by destination.
#[derive(Debug, Clone)]
pub struct WebhookRegistrationOutcome {
    /// The public result, listed in the API response. It never carries the webhook secret.
    pub result: WebhookRegistrationResult,
    /// Metadata the connector asked to merge into the merchant connector account.
    pub metadata: Option<common_utils::pii::SecretSerdeValue>,
    /// The secret to persist as `merchant_secret`: only a registration that succeeded and named
    /// the webhook it created hands one over.
    pub webhook_secret: Option<Secret<String>>,
}

impl WebhookRegistrationOutcome {
    pub fn from_connector_response(
        identifier: ScopeIdentifier,
        response: Result<ConnectorWebhookRegisterResponse, ErrorResponse>,
    ) -> Self {
        match response {
            Ok(success) => {
                let registered = success.status == common_enums::WebhookRegistrationStatus::Success
                    && success.connector_webhook_id.is_some();
                Self {
                    result: WebhookRegistrationResult {
                        identifier,
                        status: success.status,
                        connector_webhook_id: success.connector_webhook_id,
                        error: None,
                    },
                    metadata: success.metadata,
                    webhook_secret: success.webhook_secret.filter(|_| registered),
                }
            }
            Err(err) => Self {
                result: WebhookRegistrationResult {
                    identifier,
                    status: common_enums::WebhookRegistrationStatus::Failure,
                    connector_webhook_id: None,
                    error: Some(WebhookRegistrationError {
                        code: err.code,
                        message: err.message,
                    }),
                },
                metadata: None,
                webhook_secret: None,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectorWebhookGenerateSecretResponse {
    pub secret: Option<Secret<String>>,
    pub status: common_enums::WebhookSecretGenerationStatus,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}
