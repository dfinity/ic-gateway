use std::{cell::RefCell, error::Error as StdError};

use axum::response::{IntoResponse, Response};
use candid::Principal;
use fqdn::FQDN;
use http::{
    HeaderValue, StatusCode,
    header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE},
};
use ic_bn_lib::{
    hickory_resolver::net::NetError,
    http::{
        Error as HttpError,
        headers::{CONTENT_TYPE_HTML, X_IC_ERROR_CAUSE},
    },
    ic_agent::{AgentError, agent::RejectCode},
};
use ic_http_gateway_protocol::HttpGatewayError;
use serde::{Deserialize, Serialize};
use serde_json::to_string_pretty;
use strum::{Display, IntoStaticStr};
use tokio::task_local;

use super::ic::BNResponseMetadata;
use crate::routing::{CONTENT_TYPE_JSON, RequestType};

#[derive(Default, Clone)]
pub struct ErrorContext {
    pub request_type: RequestType,
    pub canister_id: Option<Principal>,
    pub is_browser: bool,
    pub disable_html_error_messages: bool,
    pub authority: Option<FQDN>,
    pub alternate_error_domain: Option<FQDN>,
}

#[derive(Serialize, Deserialize)]
struct ErrorMessage {
    error_type: String,
    description: String,
    details: Option<String>,
}

task_local! {
    pub static ERROR_CONTEXT: RefCell<ErrorContext>;
}

const ERROR_PAGE_TEMPLATE: &str = include_str!("error_pages/template.html");
const CANISTER_SECTION_TEMPLATE: &str =
    include_str!("error_pages/components/canister_section.html");
const RETRY_SECTION_TEMPLATE: &str = include_str!("error_pages/components/retry_section.html");
const RETRY_LOGIC: &str = include_str!("error_pages/components/retry_logic.js");
const APPEAL_SECTION: &str = include_str!("error_pages/components/appeal_section.html");
/// Origin of the appeal form, a macro so that the constants below can be built from it
macro_rules! appeal_form_origin {
    () => {
        "https://forms.kebabstack.com"
    };
}

/// Origin of the appeal form: the page frames it and talks to it, see the appeal section
const APPEAL_FORM_ORIGIN: &str = appeal_form_origin!();
/// The appeal form, which the appeal section shows in a frame and links to
const APPEAL_FORM_URL: &str = concat!(appeal_form_origin!(), "/#/f/f5b48dbfd445c4");

/// Content Security Policy of the HTML error pages.
/// They're served on the origins of the dapps, so they're allowed to run only their own inline
/// scripts & styles, and to frame only the appeal form: no script from another origin.
const ERROR_PAGE_CSP: HeaderValue = HeaderValue::from_static(concat!(
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; ",
    "frame-src ",
    appeal_form_origin!(),
    "; base-uri 'none'; form-action 'none'"
));

const ALTERNATE_ERROR: &str = include_str!("error_pages/caffeine_error.html");
const ALTERNATE_ERROR_UNKNOWN_DOMAIN: &str =
    include_str!("error_pages/caffeine_error_unknown_domain.html");

const CANISTER_ERROR_SVG: &str = include_str!("error_pages/assets/canister-error.svg");
const CANISTER_WARNING_SVG: &str = include_str!("error_pages/assets/canister-warning.svg");
const GENERAL_ERROR_SVG: &str = include_str!("error_pages/assets/general-error.svg");
const SUBNET_SVG: &str = include_str!("error_pages/assets/subnet.svg");

// Process error chain trying to find given error type
pub fn error_infer<E: StdError + Send + Sync + 'static>(error: &anyhow::Error) -> Option<&E> {
    for cause in error.chain() {
        if let Some(e) = cause.downcast_ref() {
            return Some(e);
        }
    }

    None
}

#[derive(Debug, Clone, Display, IntoStaticStr, Eq, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum RateLimitCause {
    Normal,
    BoundaryNode,
}

// Creates the response from RateLimitCause and injects itself into extensions to be visible by middleware
impl IntoResponse for RateLimitCause {
    fn into_response(self) -> Response {
        ErrorCause::RateLimited(self).into_response()
    }
}

#[derive(Debug, Clone, Display, IntoStaticStr, Eq, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum CanisterError {
    NotFound(Option<Principal>),
    Reject,
    Error(String),
    Frozen,
    IdIncorrect(String),
    IdNotResolved,
    RouteNotFound(Option<Principal>),
}

#[derive(Debug, Clone, Display, IntoStaticStr, Eq, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum BackendError {
    Dns(String),
    Connect,
    Timeout,
    BodyTimeout,
    Body(String),
    TLSOther(String),
    TLSCert(String),
    BoundaryNode(String),
    HttpGateway(String),
    Other(String),
    ResponseVerification(String),
}

impl BackendError {
    pub fn details(&self) -> Option<String> {
        match self {
            Self::Dns(x)
            | Self::Body(x)
            | Self::TLSOther(x)
            | Self::TLSCert(x)
            | Self::BoundaryNode(x)
            | Self::HttpGateway(x)
            | Self::Other(x) => Some(x.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Display, IntoStaticStr, Eq, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum ClientError {
    BodyTooLarge,
    BodyTimeout,
    Body(String),
    IncorrectPrincipal,
    MalformedRequest(String),
    NoAuthority,
    UnknownDomain(FQDN),
    DomainCanisterMismatch(Principal),
    SubnetNotFound,
}

impl ClientError {
    pub fn details(&self) -> Option<String> {
        match self {
            Self::Body(x) | Self::MalformedRequest(x) => Some(x.clone()),
            Self::UnknownDomain(x) => Some(x.to_string()),
            Self::DomainCanisterMismatch(x) => {
                Some(format!("The canister {x} is not served by this domain"))
            }
            _ => None,
        }
    }
}

/// Categorized possible causes for request processing failures
#[derive(Debug, Clone, Display, Eq, PartialEq)]
#[strum(serialize_all = "snake_case")]
pub enum ErrorCause {
    LoadShed,
    SubnetUnavailable,
    NoRoutingTable,
    Denylisted,
    Forbidden,
    #[strum(to_string = "client_{0}")]
    Client(ClientError),
    #[strum(to_string = "backend_{0}")]
    Backend(BackendError),
    #[strum(to_string = "canister_{0}")]
    Canister(CanisterError),
    #[strum(serialize = "rate_limited_{0}")]
    RateLimited(RateLimitCause),
    #[strum(serialize = "internal_server_error")]
    Other(String),
}

impl ErrorCause {
    pub fn details(&self) -> Option<String> {
        match self {
            Self::Client(x) => x.details(),
            Self::Backend(x) => x.details(),
            Self::Canister(CanisterError::IdIncorrect(x)) | Self::Other(x) => Some(x.clone()),
            Self::RateLimited(x) => Some(x.to_string()),
            _ => None,
        }
    }

    // Methods below are not implemented as From<> due to ambiguity

    // Convert from client-side error
    pub fn from_client_error(e: HttpError) -> Self {
        match e {
            HttpError::BodyReadingFailed(v) => Self::Client(ClientError::Body(v)),
            HttpError::BodyTimedOut => Self::Client(ClientError::BodyTimeout),
            HttpError::BodyTooBig => Self::Client(ClientError::BodyTooLarge),
            _ => Self::Other(e.to_string()),
        }
    }

    // Convert from backend error
    pub fn from_backend_error(e: HttpError) -> Self {
        match e {
            HttpError::RequestFailed(v) => Self::from(&v),
            HttpError::BodyReadingFailed(v) => Self::Backend(BackendError::Body(v)),
            HttpError::BodyTimedOut => Self::Backend(BackendError::BodyTimeout),
            _ => Self::Backend(BackendError::Other(e.to_string())),
        }
    }
}

// Creates the response from ErrorCause and injects itself into extensions to be visible by middleware
impl IntoResponse for ErrorCause {
    fn into_response(self) -> Response {
        let client_facing_error: ErrorClientFacing = (&self).into();
        let mut resp = client_facing_error.into_response();
        resp.extensions_mut().insert(self);
        resp
    }
}

impl From<&reqwest::Error> for ErrorCause {
    fn from(e: &reqwest::Error) -> Self {
        if e.is_connect() {
            return Self::Backend(BackendError::Connect);
        }

        if e.is_timeout() {
            return Self::Backend(BackendError::Timeout);
        }

        Self::Backend(BackendError::Other(e.to_string()))
    }
}

// TODO update in `ic-boundary` to "canister_route_not_found" and then remove CANISTER_NOT_FOUND
const CANISTER_NOT_FOUND: &str = "canister_not_found";
const CANISTER_ROUTE_NOT_FOUND: &str = "canister_route_not_found";
const SUBNET_NOT_FOUND: &str = "subnet_not_found";
const NO_HEALTHY_NODES: &str = "no_healthy_nodes";
const NO_ROUTING_TABLE: &str = "no_routing_table";
const FORBIDDEN: &str = "forbidden";
const LOAD_SHED: &str = "load_shed";

impl From<&BNResponseMetadata> for Option<ErrorCause> {
    fn from(v: &BNResponseMetadata) -> Self {
        if let Some(x) = v.status
            && x.is_success()
        {
            return None;
        }

        if ["", "none"].contains(&v.error_cause.as_str()) {
            return None;
        }

        if v.error_cause.starts_with("rate_limited") {
            return Some(ErrorCause::RateLimited(RateLimitCause::BoundaryNode));
        }

        let canister_id = ERROR_CONTEXT
            .try_with(|x| x.borrow().canister_id)
            .ok()
            .flatten();

        Some(match v.error_cause.as_ref() {
            NO_HEALTHY_NODES => ErrorCause::SubnetUnavailable,
            CANISTER_NOT_FOUND | CANISTER_ROUTE_NOT_FOUND => {
                ErrorCause::Canister(CanisterError::RouteNotFound(canister_id))
            }
            SUBNET_NOT_FOUND => ErrorCause::Client(ClientError::SubnetNotFound),
            FORBIDDEN => ErrorCause::Forbidden,
            LOAD_SHED => ErrorCause::LoadShed,
            NO_ROUTING_TABLE => ErrorCause::NoRoutingTable,
            _ => ErrorCause::Backend(BackendError::BoundaryNode(v.error_cause.clone())),
        })
    }
}

impl From<HttpGatewayError> for ErrorCause {
    fn from(v: HttpGatewayError) -> Self {
        let canister_id = ERROR_CONTEXT
            .try_with(|x| x.borrow().canister_id)
            .ok()
            .flatten();

        match v {
            HttpGatewayError::ResponseVerificationError(e) => {
                Self::Backend(BackendError::ResponseVerification(e.to_string()))
            }
            HttpGatewayError::AgentError(ae) => match ae.as_ref() {
                AgentError::CertifiedReject { reject, .. }
                | AgentError::UncertifiedReject { reject, .. } => match reject.reject_code {
                    RejectCode::CanisterError => {
                        Self::Canister(CanisterError::Error(reject.reject_message.clone()))
                    }
                    RejectCode::SysTransient if reject.reject_message.contains("frozen") => {
                        Self::Canister(CanisterError::Frozen)
                    }
                    RejectCode::CanisterReject => Self::Canister(CanisterError::Reject),
                    RejectCode::DestinationInvalid => {
                        Self::Canister(CanisterError::NotFound(canister_id))
                    }
                    _ => Self::Backend(BackendError::Other(ae.to_string())),
                },
                AgentError::InvalidHttpResponse(x) if rejected_as_unverifiable(x) => {
                    Self::Backend(BackendError::ResponseVerification(ae.to_string()))
                }
                _ => Self::Backend(BackendError::HttpGateway(ae.to_string())),
            },
            _ => Self::Backend(BackendError::HttpGateway(v.to_string())),
        }
    }
}

/// Whether the HTTP gateway library rejected the response since it couldn't verify it, judging
/// by the message of its `AgentError::InvalidHttpResponse`: the library tells these apart from
/// the other invalid responses only in the message.
/// That's a 206 response to a request without `Range` whose `Content-Range` isn't covered by
/// its verification (e.g. one verified with v1), so it can't be stitched with the other chunks.
/// It's matched by the whole of the library's message, which is fixed: other messages quote the
/// canister's `Content-Range` (e.g. `Invalid Content-Range header '...'`), so a canister could
/// make them contain any part of it.
/// Should the library's wording change, these would be reported as `HttpGateway` errors:
/// their error cause and page would differ, but they'd still be rejected.
fn rejected_as_unverifiable(message: &str) -> bool {
    message
        == "missing Content-Range header in 206 response, or it is not covered by response \
            verification"
}

impl From<anyhow::Error> for ErrorCause {
    fn from(e: anyhow::Error) -> Self {
        // Check if it's a DNS error
        if let Some(e) = error_infer::<NetError>(&e) {
            return Self::Backend(BackendError::Dns(e.to_string()));
        }

        // Check if it's a Rustls error
        if let Some(e) = error_infer::<rustls::Error>(&e) {
            return match e {
                rustls::Error::InvalidCertificate(v) => {
                    Self::Backend(BackendError::TLSCert(format!("{v:?}")))
                }
                rustls::Error::NoCertificatesPresented => {
                    Self::Backend(BackendError::TLSCert("no certificate presented".into()))
                }
                _ => Self::Backend(BackendError::TLSOther(e.to_string())),
            };
        }

        // Check if it's a known Reqwest error
        if let Some(e) = error_infer::<reqwest::Error>(&e) {
            return Self::from(e);
        }

        if error_infer::<http_body_util::LengthLimitError>(&e).is_some() {
            return Self::Client(ClientError::BodyTooLarge);
        }

        Self::Other(e.to_string())
    }
}

#[derive(Debug, Clone, Display)]
#[strum(serialize_all = "snake_case")]
pub enum ErrorClientFacing {
    #[strum(serialize = "subnet_updating")]
    SubnetUnavailable,
    Denylisted,
    Forbidden,
    LoadShed,
    #[strum(serialize = "internal_server_error")]
    Other(String),
    RateLimited,
    #[strum(to_string = "client_{0}")]
    Client(ClientError),
    #[strum(to_string = "backend_{0}")]
    Backend(BackendError),
    #[strum(to_string = "canister_{0}")]
    Canister(CanisterError),
}

impl ErrorClientFacing {
    fn data(&self) -> ErrorData {
        match self {
            // Client errors
            Self::Client(ClientError::SubnetNotFound) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Subnet Not Found".into(),
                description: "The requested subnet was not found.".into(),
                icon: SUBNET_SVG.into(),
                ..Default::default()
            },
            Self::Client(ClientError::UnknownDomain(d)) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Unknown Domain".into(),
                description: "The requested domain is not served by this HTTP gateway. Please check that the address is correct.".into(),
                details: Some(format!("The domain {d} is not served by this gateway")),
                ..Default::default()
            },
            Self::Client(ClientError::DomainCanisterMismatch(canister_id)) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Canister Not Available Through This Gateway".into(),
                description: "This canister is not served through this gateway. Use a gateway that matches the canister's configuration.".into(),
                description_html: Some(format!(
                    r#"
                        This canister is not served through this gateway. Use a gateway that matches the canister's configuration:<br>
                        <a href="https://{canister_id}.icp0.io" target="_blank" rel="noopener noreferrer" class="external-link">
                            {canister_id}.icp0.io
                    </a>.
                "#).trim().into()),
                canister_id: Some(*canister_id),
                canister_section: true,
                ..Default::default()
            },
            Self::Client(ClientError::IncorrectPrincipal) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Incorrect Principal".into(),
                description: "The principal in the request is incorrectly formatted.".into(),
                ..Default::default()
            },
            Self::Client(ClientError::MalformedRequest(x)) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Malformed Request".into(),
                description: "Your request was not correctly formed.".into(),
                details: Some(x.clone()),
                ..Default::default()
            },
            Self::Client(ClientError::NoAuthority) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Missing Authority".into(),
                description: "The request is missing the required authority information (e.g. 'Host' header).".into(),
                ..Default::default()
            },
            Self::Client(ClientError::BodyTooLarge) => ErrorData {
                status_code: StatusCode::PAYLOAD_TOO_LARGE,
                title: "Payload too Large".into(),
                description: "The data you sent is too large for the Internet Computer to handle. Please reduce your payload and try again.".into(),
                ..Default::default()
            },
            // The remaining errors are never shown to the clients: if the request never completes we don't send response obviously.
            // So there's no need to provide any details. Code 408 is informational (for logging) - clients never see it.
            Self::Client(_) => ErrorData {
                status_code: StatusCode::REQUEST_TIMEOUT,
                title: "".into(),
                description: "".into(),
                ..Default::default()
            },

            // Backend errors
            Self::Backend(BackendError::ResponseVerification(e)) => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Response Verification Error".into(),
                description: "The response from the canister failed verification and cannot be trusted. If you understand the risks, you can retry using the raw domain to bypass certification.".into(),
                details: Some(e.clone()),
                ..Default::default()
            },
            Self::Backend(e) => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Upstream Unavailable".into(),
                description: "The HTTP gateway is temporarily unable to process the request. Please try again later. If this persists, check the status page for updates and reach out on the ICP developer forum.".into(),
                details: e.details(),
                icon: SUBNET_SVG.into(),
                ..Default::default()
            },

            // Canister errors
            Self::Canister(CanisterError::NotFound(v) | CanisterError::RouteNotFound(v)) => {
                let canister_id = v.map_or_else(|| "unknown".into(), |x| x.to_string());

                ErrorData {
                    status_code: StatusCode::NOT_FOUND,
                    title: "Canister Not Found".into(),
                    description: format!("The requested canister ({canister_id}) does not exist or is no longer available on the Internet Computer."),
                    canister_id: *v,
                    canister_section: true,
                    icon: CANISTER_ERROR_SVG.into(),
                    ..Default::default()
                }
            },
            Self::Canister(CanisterError::Reject) => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Request Rejected".into(),
                description: "The canister explicitly rejected the request.".into(),
                icon: CANISTER_WARNING_SVG.into(),
                ..Default::default()
            },
            Self::Canister(CanisterError::Error(e)) => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Canister Error".into(),
                description: r"The canister failed to process your request.
                    This may be due to an issue with the canister's program, the resources it has allocated, or its configuration.
                    This is not an ICP issue, but local to this specific canister. You might want to try again in a moment.
                    If the problem persists, please reach out to the developers or check the ICP developer forum.".trim().into(),
                details: Some(e.clone()),
                icon: CANISTER_ERROR_SVG.into(),
                ..Default::default()
            },
            Self::Canister(CanisterError::Frozen) => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Canister Temporarily Unavailable".into(),
                description: "The canister has run out of cycles. You or others can top it up to restore functionality.".into(),
                description_html: Some(r#"
                    The canister has run out of "cycles", the computational resource it needs to operate.
                    You or others can top it up to restore functionality:<br>
                    <a href="https://internetcomputer.org/docs/building-apps/canister-management/topping-up"
                        target="_blank" rel="noopener noreferrer" class="external-link">
                        Learn how to top up a canister.
                    </a>
                "#.trim().into()),
                icon: CANISTER_ERROR_SVG.into(),
                ..Default::default()
            },
            Self::Canister(CanisterError::IdNotResolved) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Canister ID Not Resolved".into(),
                description: "The gateway couldn't determine the destination canister for this request. Ensure the request includes a valid canister ID or uses a recognized domain.".into(),
                icon: CANISTER_WARNING_SVG.into(),
                ..Default::default()
            },
            Self::Canister(CanisterError::IdIncorrect(e)) => ErrorData {
                status_code: StatusCode::BAD_REQUEST,
                title: "Incorrect Canister ID".into(),
                description: "The canister ID you provided is invalid. Please verify the canister ID and try again.".into(),
                details: Some(e.clone()),
                icon: CANISTER_ERROR_SVG.into(),
                ..Default::default()
            },

            // Other errors
            Self::SubnetUnavailable => ErrorData {
                status_code: StatusCode::SERVICE_UNAVAILABLE,
                title: "Subnet Upgrade".into(),
                description: "The protocol currently upgrades this part of the Internet Computer. It should be back momentarily. No worries—your data is safe!".into(),
                retry_message: Some("Wait a few minutes and refresh this page.".into()),
                icon: SUBNET_SVG.into(),
                ..Default::default()
            },
            Self::Denylisted => ErrorData {
                status_code: StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
                title: "Unavailable Due to Policy Violation".into(),
                description: "Access to this resource is denied due to a violation of the code of conduct.".into(),
                description_html: Some(r#"
                    This gateway denies access to the requested resource due to a violation of the
                    <a href="https://dfinity.org/boundary-nodes/ic0-app/code-of-conduct/" target="_blank" rel="noopener noreferrer" class="external-link">code of conduct.</a>.
                    If you believe this is an error, please file an appeal:"#.trim().into()),
                appeal_section: true,
                ..Default::default()
            },
            Self::Forbidden => ErrorData {
                status_code: StatusCode::FORBIDDEN,
                title: "Access Forbidden".into(),
                description: "Access to this resource is denied by the current set of application firewall rules.".into(),
                icon: SUBNET_SVG.into(),
                ..Default::default()
            },
            Self::LoadShed => ErrorData {
                status_code: StatusCode::TOO_MANY_REQUESTS,
                title: "Too Many Requests".into(),
                description: "The HTTP gateway is experiencing high load and cannot process your request right now. Please try again later.".into(),
                ..Default::default()
            },
            Self::RateLimited => ErrorData {
                status_code: StatusCode::TOO_MANY_REQUESTS,
                title: "Rate Limited".into(),
                description: "Your request has exceeded the rate limit. Please slow down your requests and try again in a moment.".into(),
                ..Default::default()
            },
            Self::Other(e) => ErrorData {
                status_code: StatusCode::INTERNAL_SERVER_ERROR,
                title: "Internal Gateway Error".into(),
                description: "Something went wrong. Please try again later.".into(),
                details: Some(e.clone()),
                ..Default::default()
            },
        }
    }
}

impl From<&ErrorCause> for ErrorClientFacing {
    fn from(v: &ErrorCause) -> Self {
        match v {
            ErrorCause::LoadShed => Self::LoadShed,
            ErrorCause::SubnetUnavailable => Self::SubnetUnavailable,
            ErrorCause::Denylisted => Self::Denylisted,
            ErrorCause::Forbidden => Self::Forbidden,
            ErrorCause::RateLimited(_) => Self::RateLimited,
            ErrorCause::Client(x) => Self::Client(x.clone()),
            ErrorCause::Backend(x) => Self::Backend(x.clone()),
            ErrorCause::Canister(x) => Self::Canister(x.clone()),
            ErrorCause::NoRoutingTable => Self::Other("No routing table available".into()),
            ErrorCause::Other(x) => Self::Other(x.clone()),
        }
    }
}

// Creates the response from ErrorClientFacing
impl IntoResponse for ErrorClientFacing {
    fn into_response(self) -> Response {
        let ctx = ERROR_CONTEXT
            .try_with(|x| x.borrow().clone())
            .unwrap_or_default();

        let mut error_data = self.data();
        // Not every error carries the canister ID, so fall back to the one from the request.
        // With the domain, it lets the appeal form identify the canister, also behind a custom domain.
        error_data.canister_id = error_data.canister_id.or(ctx.canister_id);
        error_data.appeal_domain.clone_from(&ctx.authority);

        // Return an HTML error page if it was an HTTP request and it was sent from a browser.
        let (body, content_type, html) = if ctx.request_type == RequestType::Http
            && ctx.is_browser
            && !ctx.disable_html_error_messages
        {
            // Check if this is an alternate error domain
            // and produce alternate errors in this case
            let msg = if ctx
                .alternate_error_domain
                .as_ref()
                .zip(ctx.authority.as_ref())
                .map(|(alternate, authority)| authority.is_subdomain_of(alternate))
                .is_some_and(|x| x)
            {
                match self {
                    Self::Client(ClientError::UnknownDomain(_)) => ALTERNATE_ERROR_UNKNOWN_DOMAIN,
                    _ => ALTERNATE_ERROR,
                }
                .to_string()
            } else {
                error_data.html()
            };

            (msg, CONTENT_TYPE_HTML, true)
        } else {
            let msg = ErrorMessage {
                error_type: self.to_string(),
                description: error_data.description,
                details: error_data.details,
            };

            // this never fails
            let js = to_string_pretty(&msg).unwrap();

            (js, CONTENT_TYPE_JSON, false)
        };

        // Build the final response
        let mut resp = (error_data.status_code, body).into_response();

        // Insert the error cause header
        resp.headers_mut().insert(
            X_IC_ERROR_CAUSE,
            HeaderValue::from_str(&self.to_string()).unwrap(), // This should never fail
        );
        resp.headers_mut().insert(CONTENT_TYPE, content_type);
        if html {
            resp.headers_mut()
                .insert(CONTENT_SECURITY_POLICY, ERROR_PAGE_CSP);
        }

        resp
    }
}

/// URL of the appeal form's frame with the context of the error: the form gets it in the
/// `ctx_*` parameters. The script in the appeal section adds the page's origin.
fn appeal_form_url(domain: &str, canister_id: &str) -> String {
    let params = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("embed", "1")
        .append_pair("theme", "system")
        .append_pair("ctx_domain", domain)
        .append_pair("ctx_canister_id", canister_id)
        .finish();

    format!("{APPEAL_FORM_URL}?{params}")
}

struct ErrorData {
    status_code: StatusCode,
    title: String,
    description: String,
    description_html: Option<String>,
    details: Option<String>,
    retry_message: Option<String>,
    /// The canister the error is about, if known
    canister_id: Option<Principal>,
    /// Shows a box with the canister ID (needs `canister_id`)
    canister_section: bool,
    appeal_section: bool,
    appeal_domain: Option<FQDN>,
    icon: String,
}

impl Default for ErrorData {
    fn default() -> Self {
        Self {
            status_code: StatusCode::SERVICE_UNAVAILABLE,
            title: String::new(),
            description: String::new(),
            description_html: None,
            details: None,
            retry_message: None,
            canister_id: None,
            canister_section: false,
            appeal_section: false,
            appeal_domain: None,
            icon: GENERAL_ERROR_SVG.into(),
        }
    }
}

impl ErrorData {
    pub fn html(&self) -> String {
        let mut tpl = ERROR_PAGE_TEMPLATE
            .replace("{{ERROR_CODE}}", self.status_code.as_str())
            .replace("{{ERROR_TITLE}}", &self.title);
        if let Some(description) = &self.description_html {
            tpl = tpl.replace("{{ERROR_DESCRIPTION}}", description);
        } else {
            tpl = tpl.replace("{{ERROR_DESCRIPTION}}", &self.description);
        }
        tpl = tpl.replace("{{IMAGE_SVG}}", self.icon.as_str());

        if let Some(retry_message) = &self.retry_message {
            tpl = tpl
                .replace("{{RETRY_SECTION}}", RETRY_SECTION_TEMPLATE)
                .replace("{{RETRY_LOGIC}}", RETRY_LOGIC)
                .replace("{{RETRY_MESSAGE}}", retry_message);
        } else {
            tpl = tpl
                .replace("{{RETRY_SECTION}}", "")
                .replace("{{RETRY_LOGIC}}", "");
        }

        if self.canister_section && self.canister_id.is_some() {
            tpl = tpl.replace("{{CANISTER_SECTION}}", CANISTER_SECTION_TEMPLATE);
        } else {
            tpl = tpl.replace("{{CANISTER_SECTION}}", "");
        }

        let canister_id = self.canister_id.map_or_default(|x| x.to_string());

        if self.appeal_section {
            let domain = self
                .appeal_domain
                .as_ref()
                .map_or_default(|x| x.to_string());

            // The URL goes into an attribute: it's URL-encoded already, so only `&` needs escaping
            let url = appeal_form_url(&domain, &canister_id).replace('&', "&amp;");
            tpl = tpl.replace(
                "{{APPEAL_SECTION}}",
                &APPEAL_SECTION
                    .replace("{{APPEAL_FORM_URL}}", &url)
                    .replace("{{APPEAL_FORM_ORIGIN}}", APPEAL_FORM_ORIGIN)
                    .replace("{{APPEAL_FORM_LINK}}", APPEAL_FORM_URL),
            );
        } else {
            tpl = tpl.replace("{{APPEAL_SECTION}}", "");
        }

        tpl.replace("{{CANISTER_ID}}", &canister_id)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::sync::Arc;

    use fqdn::fqdn;
    use http::HeaderMap;
    use http_body_util::BodyExt;
    use ic_bn_lib::{
        http::headers::X_IC_ERROR_CAUSE,
        hval,
        ic_agent::{AgentError, agent::RejectResponse},
    };

    #[tokio::test]
    async fn test_error_cause() {
        // Basic naming
        assert_eq!(
            ErrorCause::Backend(BackendError::BodyTimeout).to_string(),
            "backend_body_timeout"
        );
        assert_eq!(
            ErrorCause::Backend(BackendError::Dns("foo".into())).to_string(),
            "backend_dns"
        );
        assert_eq!(
            ErrorCause::Canister(CanisterError::Frozen).to_string(),
            "canister_frozen"
        );
        assert_eq!(
            ErrorCause::Canister(CanisterError::IdIncorrect("bar".into())).to_string(),
            "canister_id_incorrect"
        );

        // Mapping of Rustls errors
        let err = anyhow::Error::new(rustls::Error::NoCertificatesPresented);
        assert!(matches!(
            ErrorCause::from(err),
            ErrorCause::Backend(BackendError::TLSCert(_))
        ));

        let err = anyhow::Error::new(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ));
        assert!(matches!(
            ErrorCause::from(err),
            ErrorCause::Backend(BackendError::TLSCert(_))
        ));

        let err = anyhow::Error::new(rustls::Error::BadMaxFragmentSize);
        assert!(matches!(
            ErrorCause::from(err),
            ErrorCause::Backend(BackendError::TLSOther(_))
        ));

        // Mapping of "error_cause" BN headers
        let cases = [
            (NO_HEALTHY_NODES, Some(ErrorCause::SubnetUnavailable)),
            (NO_ROUTING_TABLE, Some(ErrorCause::NoRoutingTable)),
            (FORBIDDEN, Some(ErrorCause::Forbidden)),
            (LOAD_SHED, Some(ErrorCause::LoadShed)),
            (
                CANISTER_NOT_FOUND,
                Some(ErrorCause::Canister(CanisterError::RouteNotFound(None))),
            ),
            (
                CANISTER_ROUTE_NOT_FOUND,
                Some(ErrorCause::Canister(CanisterError::RouteNotFound(None))),
            ),
            (
                SUBNET_NOT_FOUND,
                Some(ErrorCause::Client(ClientError::SubnetNotFound)),
            ),
            (
                "foo",
                Some(ErrorCause::Backend(BackendError::BoundaryNode(
                    "foo".into(),
                ))),
            ),
            ("", None),
            ("none", None),
        ];
        for (hdr, err) in cases {
            let mut hm = HeaderMap::new();
            hm.insert(X_IC_ERROR_CAUSE, hval!(hdr));
            let meta = BNResponseMetadata::from(&mut hm);
            let error_cause = Option::<ErrorCause>::from(&meta);
            assert_eq!(error_cause, err);
        }

        // Check that successful status code emits no error regardless of headers
        let mut hm = HeaderMap::new();
        hm.insert(X_IC_ERROR_CAUSE, hval!(NO_HEALTHY_NODES));
        let mut meta = BNResponseMetadata::from(&mut hm);
        meta.status = Some(StatusCode::OK);
        let error_cause = Option::<ErrorCause>::from(&meta);
        assert_eq!(error_cause, None);

        // Mapping of agent errors
        let cases = [
            (
                AgentError::CertifiedReject {
                    reject: RejectResponse {
                        reject_code: RejectCode::CanisterError,
                        reject_message: "".into(),
                        error_code: None,
                    },
                    operation: None,
                },
                ErrorCause::Canister(CanisterError::Error("".into())),
            ),
            (
                AgentError::CertifiedReject {
                    reject: RejectResponse {
                        reject_code: RejectCode::CanisterReject,
                        reject_message: "".into(),
                        error_code: None,
                    },
                    operation: None,
                },
                ErrorCause::Canister(CanisterError::Reject),
            ),
            (
                AgentError::CertifiedReject {
                    reject: RejectResponse {
                        reject_code: RejectCode::DestinationInvalid,
                        reject_message: "".into(),
                        error_code: None,
                    },
                    operation: None,
                },
                ErrorCause::Canister(CanisterError::NotFound(None)),
            ),
            (
                AgentError::CertifiedReject {
                    reject: RejectResponse {
                        reject_code: RejectCode::SysTransient,
                        reject_message: "foo frozen foo".into(),
                        error_code: None,
                    },
                    operation: None,
                },
                ErrorCause::Canister(CanisterError::Frozen),
            ),
        ];
        for (ae, err) in cases {
            let http_gw_error = HttpGatewayError::AgentError(Arc::new(ae));
            assert_eq!(ErrorCause::from(http_gw_error), err);
        }

        let ae = Arc::new(AgentError::CertifiedReject {
            reject: RejectResponse {
                reject_code: RejectCode::SysFatal,
                reject_message: "".into(),
                error_code: None,
            },
            operation: None,
        });
        let http_gw_error = HttpGatewayError::AgentError(ae.clone());
        assert_eq!(
            ErrorCause::from(http_gw_error),
            ErrorCause::Backend(BackendError::Other(ae.to_string()))
        );

        // The responses that the HTTP gateway library rejected since it couldn't verify them
        // are verification errors, the other invalid ones aren't. The messages are those of
        // ic-http-gateway-protocol.
        let invalid_response = |msg: &str| {
            let ae = Arc::new(AgentError::InvalidHttpResponse(msg.into()));
            (
                ErrorCause::from(HttpGatewayError::AgentError(ae.clone())),
                ae.to_string(),
            )
        };
        let (cause, details) = invalid_response(
            "missing Content-Range header in 206 response, or it is not covered by response \
             verification",
        );
        assert_eq!(
            cause,
            ErrorCause::Backend(BackendError::ResponseVerification(details))
        );
        for msg in [
            "Streaming callback canister aaaaa-aa does not match the requested canister \
             2vxsx-fae",
            "unexpected StreamingStrategy in 206 response",
            "Invalid Content-Range header 'foo'",
            // The canister's own Content-Range, which the library quotes, can't make it one
            "Invalid Content-Range header 'missing Content-Range header in 206 response, or it \
             is not covered by response verification'",
            "Invalid bytes spec in Content-Range header 'Response Verification'",
        ] {
            let (cause, details) = invalid_response(msg);
            assert_eq!(
                cause,
                ErrorCause::Backend(BackendError::HttpGateway(details)),
                "{msg}"
            );
        }

        // Test alternate errors
        let context = RefCell::new(ErrorContext {
            alternate_error_domain: Some(fqdn!("caffeine.ai")),
            is_browser: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foobar.caffeine.ai")),
            ..Default::default()
        });

        let error = ErrorCause::Client(ClientError::UnknownDomain(fqdn!("foo")));
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context.clone(), async move {
                let resp = error.into_response();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, ALTERNATE_ERROR_UNKNOWN_DOMAIN.as_bytes());
            })
            .await;

        let error = ErrorCause::Canister(CanisterError::Error("".into()));
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context, async move {
                let resp = error.into_response();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(body, ALTERNATE_ERROR.as_bytes());
            })
            .await;

        let context = RefCell::new(ErrorContext {
            alternate_error_domain: Some(fqdn!("caffeine.ai")),
            is_browser: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foobar.cocaine.ai")),
            ..Default::default()
        });

        let error = ErrorCause::Client(ClientError::UnknownDomain(fqdn!("foo")));
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context.clone(), async move {
                let resp = error.into_response();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                assert_ne!(body, ALTERNATE_ERROR_UNKNOWN_DOMAIN.as_bytes());
            })
            .await;

        // Test browser
        let context = RefCell::new(ErrorContext {
            is_browser: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foobar")),
            ..Default::default()
        });

        let error = ErrorCause::SubnetUnavailable;
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context.clone(), async move {
                let resp = error.into_response();
                assert_eq!(
                    resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
                    CONTENT_TYPE_HTML
                );
            })
            .await;

        // Test non-browser
        let context = RefCell::new(ErrorContext {
            request_type: RequestType::Http,
            authority: Some(fqdn!("foobar")),
            ..Default::default()
        });

        let error = ErrorCause::SubnetUnavailable;
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context.clone(), async move {
                let resp = error.into_response();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                let msg: ErrorMessage = serde_json::from_slice(&body).unwrap();
                assert_eq!(msg.error_type, "subnet_updating");
            })
            .await;
    }

    #[tokio::test]
    async fn test_no_friendly_messages() {
        // Should produce JSON even if is_browser == true
        let context = RefCell::new(ErrorContext {
            is_browser: true,
            disable_html_error_messages: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foobar")),
            ..Default::default()
        });

        let error = ErrorCause::Canister(CanisterError::Error("some scary error".into()));
        let error: ErrorClientFacing = (&error).into();

        ERROR_CONTEXT
            .scope(context, async move {
                let resp = error.into_response();
                assert_eq!(
                    resp.headers().get(CONTENT_TYPE).unwrap().to_str().unwrap(),
                    CONTENT_TYPE_JSON
                );
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                let msg: ErrorMessage = serde_json::from_slice(&body).unwrap();
                assert_eq!(msg.error_type, "canister_error");
                assert_eq!(msg.details, Some("some scary error".into()));
            })
            .await;
    }

    /// Every `ErrorClientFacing` variant, so the table-driven tests below can't
    /// silently skip a new one.
    fn all_client_facing() -> Vec<ErrorClientFacing> {
        let p = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        vec![
            ErrorClientFacing::SubnetUnavailable,
            ErrorClientFacing::Denylisted,
            ErrorClientFacing::Forbidden,
            ErrorClientFacing::LoadShed,
            ErrorClientFacing::RateLimited,
            ErrorClientFacing::Other("boom".into()),
            ErrorClientFacing::Client(ClientError::BodyTooLarge),
            ErrorClientFacing::Client(ClientError::BodyTimeout),
            ErrorClientFacing::Client(ClientError::Body("body".into())),
            ErrorClientFacing::Client(ClientError::IncorrectPrincipal),
            ErrorClientFacing::Client(ClientError::MalformedRequest("bad".into())),
            ErrorClientFacing::Client(ClientError::NoAuthority),
            ErrorClientFacing::Client(ClientError::UnknownDomain(fqdn!("foo.bar"))),
            ErrorClientFacing::Client(ClientError::DomainCanisterMismatch(p)),
            ErrorClientFacing::Client(ClientError::SubnetNotFound),
            ErrorClientFacing::Backend(BackendError::Dns("dns".into())),
            ErrorClientFacing::Backend(BackendError::Connect),
            ErrorClientFacing::Backend(BackendError::Timeout),
            ErrorClientFacing::Backend(BackendError::BodyTimeout),
            ErrorClientFacing::Backend(BackendError::Body("body".into())),
            ErrorClientFacing::Backend(BackendError::TLSOther("tls".into())),
            ErrorClientFacing::Backend(BackendError::TLSCert("cert".into())),
            ErrorClientFacing::Backend(BackendError::BoundaryNode("bn".into())),
            ErrorClientFacing::Backend(BackendError::HttpGateway("gw".into())),
            ErrorClientFacing::Backend(BackendError::Other("other".into())),
            ErrorClientFacing::Backend(BackendError::ResponseVerification("verify".into())),
            ErrorClientFacing::Canister(CanisterError::NotFound(Some(p))),
            ErrorClientFacing::Canister(CanisterError::NotFound(None)),
            ErrorClientFacing::Canister(CanisterError::RouteNotFound(Some(p))),
            ErrorClientFacing::Canister(CanisterError::RouteNotFound(None)),
            ErrorClientFacing::Canister(CanisterError::Reject),
            ErrorClientFacing::Canister(CanisterError::Error("err".into())),
            ErrorClientFacing::Canister(CanisterError::Frozen),
            ErrorClientFacing::Canister(CanisterError::IdIncorrect("id".into())),
            ErrorClientFacing::Canister(CanisterError::IdNotResolved),
        ]
    }

    fn browser_context() -> RefCell<ErrorContext> {
        RefCell::new(ErrorContext {
            is_browser: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foo.bar")),
            ..Default::default()
        })
    }

    /// The error pages are rendered by string substitution, so a template
    /// placeholder that nobody replaces would be served to users verbatim.
    #[test]
    fn test_error_pages_fully_rendered() {
        for e in all_client_facing() {
            let data = e.data();
            let html = data.html();

            assert!(
                !html.contains("{{"),
                "unsubstituted placeholder in page for {e}: {:?}",
                html.split("{{").nth(1).map(|x| x.split("}}").next()),
            );

            // The basics actually made it in
            assert!(
                html.contains(data.status_code.as_str()),
                "status code missing from page for {e}"
            );
            if !data.title.is_empty() {
                assert!(
                    html.contains(&data.title),
                    "title missing from page for {e}"
                );
            }
        }
    }

    /// The optional sections are included exactly when the error asks for them.
    #[test]
    fn test_error_page_sections() {
        // Retry section: only `SubnetUnavailable` sets a retry message
        let html = ErrorClientFacing::SubnetUnavailable.data().html();
        assert!(html.contains("Wait a few minutes and refresh this page."));
        assert!(html.contains(RETRY_LOGIC));

        let html = ErrorClientFacing::Forbidden.data().html();
        assert!(!html.contains(RETRY_LOGIC));

        // Canister section: only when we know which canister it was
        let p = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");
        let html = ErrorClientFacing::Canister(CanisterError::NotFound(Some(p)))
            .data()
            .html();
        assert!(html.contains(&p.to_string()));
        assert!(html.contains(r#"class="canister-error-section""#));

        let html = ErrorClientFacing::Canister(CanisterError::NotFound(None))
            .data()
            .html();
        assert!(html.contains("unknown"));
        assert!(!html.contains(r#"class="canister-error-section""#));

        // Appeal section: denylisting only
        let html = ErrorClientFacing::Denylisted.data().html();
        assert!(html.contains(r#"class="appeal-section""#));
        // Nothing known about the request -> empty values
        assert!(html.contains(&format!(
            "data-src=\"{APPEAL_FORM_URL}?embed=1&amp;theme=system&amp;ctx_domain=&amp;ctx_canister_id=\""
        )));

        let html = ErrorClientFacing::Forbidden.data().html();
        assert!(!html.contains(r#"class="appeal-section""#));
        assert!(!html.contains(APPEAL_FORM_URL));
    }

    /// The appeal form's frame URL carries the context in URL-encoded parameters
    #[test]
    fn test_appeal_form_url() {
        // Values are URL-encoded, so they can't add parameters or leave the attribute
        assert_eq!(
            appeal_form_url("foo.bar", "aaaaa-aa"),
            format!(
                "{APPEAL_FORM_URL}?embed=1&theme=system&ctx_domain=foo.bar&ctx_canister_id=aaaaa-aa"
            )
        );
        assert_eq!(
            appeal_form_url("a&b=\"<", ""),
            format!(
                "{APPEAL_FORM_URL}?embed=1&theme=system&ctx_domain=a%26b%3D%22%3C&ctx_canister_id="
            )
        );
    }

    /// HTML error pages carry a policy that blocks scripts from other origins,
    /// the JSON responses don't need one
    #[tokio::test]
    async fn test_error_page_csp() {
        for (is_browser, csp) in [(true, Some(ERROR_PAGE_CSP)), (false, None)] {
            let context = RefCell::new(ErrorContext {
                is_browser,
                request_type: RequestType::Http,
                ..Default::default()
            });

            ERROR_CONTEXT
                .scope(context, async {
                    let resp = ErrorClientFacing::Canister(CanisterError::Frozen).into_response();
                    assert_eq!(
                        resp.headers().get(CONTENT_SECURITY_POLICY).cloned(),
                        csp,
                        "browser: {is_browser}"
                    );
                })
                .await;
        }

        let csp = ERROR_PAGE_CSP;
        let csp = csp.to_str().unwrap();
        assert!(csp.contains("script-src 'unsafe-inline';"));
        assert!(csp.contains(&format!("frame-src {APPEAL_FORM_ORIGIN};")));
    }

    /// The frame, the policy that lets it in, the script that talks to it & the fallback link
    /// all point to the same form
    #[test]
    fn test_appeal_form_origin() {
        let origin = url::Url::parse(APPEAL_FORM_URL)
            .unwrap()
            .origin()
            .ascii_serialization();
        assert_eq!(origin, APPEAL_FORM_ORIGIN);

        let csp = ERROR_PAGE_CSP;
        assert!(
            csp.to_str()
                .unwrap()
                .contains(&format!("frame-src {origin};"))
        );

        let html = ErrorClientFacing::Denylisted.data().html();
        assert!(html.contains(&format!("data-src=\"{APPEAL_FORM_URL}?")));
        assert!(html.contains(&format!("const origin='{origin}';")));
        assert!(html.contains(&format!("href=\"{APPEAL_FORM_URL}\"")));
        // Nowhere else
        assert_eq!(html.matches("kebabstack.com").count(), 3);

        // The form can't navigate the page, nor can the popups it opens, which keep its sandbox
        let sandbox = html
            .split("sandbox=\"")
            .nth(1)
            .and_then(|x| x.split('"').next())
            .unwrap();
        assert!(!sandbox.contains("allow-top-navigation"), "{sandbox}");
        assert!(
            !sandbox.contains("allow-popups-to-escape-sandbox"),
            "{sandbox}"
        );
    }

    /// The appeal form gets the domain & canister id from the request context, so that
    /// appeals coming through a custom domain can be attributed to a canister.
    #[tokio::test]
    async fn test_appeal_section_context() {
        let canister_id = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        let context = RefCell::new(ErrorContext {
            is_browser: true,
            request_type: RequestType::Http,
            authority: Some(fqdn!("foo.bar")),
            canister_id: Some(canister_id),
            ..Default::default()
        });

        ERROR_CONTEXT
            .scope(context, async {
                let resp = ErrorClientFacing::Denylisted.into_response();
                assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
                assert_eq!(
                    resp.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
                    ERROR_PAGE_CSP
                );
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                let html = String::from_utf8(body.to_vec()).unwrap();

                // The form's frame gets the context in its URL
                let src = html
                    .split("data-src=\"")
                    .nth(1)
                    .and_then(|x| x.split('"').next())
                    .unwrap()
                    .replace("&amp;", "&");
                let (base, params) = src.split_once('?').unwrap();
                assert_eq!(base, APPEAL_FORM_URL);
                let params = url::form_urlencoded::parse(params.as_bytes())
                    .into_owned()
                    .collect::<Vec<_>>();
                assert_eq!(
                    params,
                    [
                        ("embed", "1"),
                        ("theme", "system"),
                        ("ctx_domain", "foo.bar"),
                        ("ctx_canister_id", &canister_id.to_string()),
                    ]
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                );

                // No script from another origin runs in the page
                assert!(!html.contains("<script src") && !html.contains(" src=\"http"));
                assert!(!html.contains("embed.js"));

                // It doesn't add the canister section to the page
                assert!(!html.contains(r#"class="canister-error-section""#));
            })
            .await;
    }

    /// `description_html` wins over `description` when rendering a page, but the
    /// JSON reply always carries the plain-text one.
    #[tokio::test]
    async fn test_error_page_html_description() {
        let error = ErrorClientFacing::Canister(CanisterError::Frozen);
        let plain = error.data().description;

        let html = error.data().html();
        assert!(html.contains("Learn how to top up a canister."));
        assert!(!html.contains(&plain));

        ERROR_CONTEXT
            .scope(RefCell::default(), async {
                let resp = ErrorClientFacing::Canister(CanisterError::Frozen).into_response();
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                let msg: ErrorMessage = serde_json::from_slice(&body).unwrap();
                assert_eq!(msg.description, plain);
                assert!(!msg.description.contains('<'));
            })
            .await;
    }

    #[test]
    fn test_error_client_facing_status_codes() {
        let p = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        let cases = [
            (
                ErrorClientFacing::SubnetUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Denylisted,
                StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS,
            ),
            (ErrorClientFacing::Forbidden, StatusCode::FORBIDDEN),
            (ErrorClientFacing::LoadShed, StatusCode::TOO_MANY_REQUESTS),
            (
                ErrorClientFacing::RateLimited,
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                ErrorClientFacing::Other("x".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                ErrorClientFacing::Client(ClientError::SubnetNotFound),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::UnknownDomain(fqdn!("foo.bar"))),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::DomainCanisterMismatch(p)),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::IncorrectPrincipal),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::MalformedRequest("x".into())),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::NoAuthority),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Client(ClientError::BodyTooLarge),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            // These never reach the client - 408 is for logging only
            (
                ErrorClientFacing::Client(ClientError::BodyTimeout),
                StatusCode::REQUEST_TIMEOUT,
            ),
            (
                ErrorClientFacing::Client(ClientError::Body("x".into())),
                StatusCode::REQUEST_TIMEOUT,
            ),
            (
                ErrorClientFacing::Backend(BackendError::Connect),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Backend(BackendError::ResponseVerification("x".into())),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::NotFound(None)),
                StatusCode::NOT_FOUND,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::RouteNotFound(None)),
                StatusCode::NOT_FOUND,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::Reject),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::Error("x".into())),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::Frozen),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::IdNotResolved),
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorClientFacing::Canister(CanisterError::IdIncorrect("x".into())),
                StatusCode::BAD_REQUEST,
            ),
        ];

        for (e, code) in cases {
            assert_eq!(e.data().status_code, code, "wrong status code for {e}");
        }
    }

    /// Every variant must produce a response with a valid `x-ic-error-cause`
    /// header - `into_response` unwraps the conversion.
    #[tokio::test]
    async fn test_error_cause_header_always_valid() {
        for e in all_client_facing() {
            let name = e.to_string();

            // Both as JSON...
            let resp = ERROR_CONTEXT
                .scope(RefCell::default(), async { e.clone().into_response() })
                .await;
            assert_eq!(resp.headers().get(X_IC_ERROR_CAUSE).unwrap(), name.as_str());
            assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), CONTENT_TYPE_JSON);

            // ...and as an HTML page
            let resp = ERROR_CONTEXT
                .scope(browser_context(), async { e.into_response() })
                .await;
            assert_eq!(resp.headers().get(X_IC_ERROR_CAUSE).unwrap(), name.as_str());
            assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), CONTENT_TYPE_HTML);
        }
    }

    /// `ErrorCause` is what ends up in metrics & logs, so the names matter.
    #[test]
    fn test_error_cause_names() {
        let p = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        let cases = [
            (ErrorCause::LoadShed, "load_shed"),
            (ErrorCause::SubnetUnavailable, "subnet_unavailable"),
            (ErrorCause::NoRoutingTable, "no_routing_table"),
            (ErrorCause::Denylisted, "denylisted"),
            (ErrorCause::Forbidden, "forbidden"),
            (ErrorCause::Other("x".into()), "internal_server_error"),
            (
                ErrorCause::RateLimited(RateLimitCause::Normal),
                "rate_limited_normal",
            ),
            (
                ErrorCause::RateLimited(RateLimitCause::BoundaryNode),
                "rate_limited_boundary_node",
            ),
            (
                ErrorCause::Client(ClientError::NoAuthority),
                "client_no_authority",
            ),
            (
                ErrorCause::Client(ClientError::UnknownDomain(fqdn!("foo.bar"))),
                "client_unknown_domain",
            ),
            (
                ErrorCause::Client(ClientError::DomainCanisterMismatch(p)),
                "client_domain_canister_mismatch",
            ),
            (
                ErrorCause::Backend(BackendError::Connect),
                "backend_connect",
            ),
            (
                ErrorCause::Backend(BackendError::ResponseVerification("x".into())),
                "backend_response_verification",
            ),
            (
                ErrorCause::Canister(CanisterError::RouteNotFound(None)),
                "canister_route_not_found",
            ),
            (
                ErrorCause::Canister(CanisterError::IdNotResolved),
                "canister_id_not_resolved",
            ),
        ];

        for (e, name) in cases {
            assert_eq!(e.to_string(), name);
        }
    }

    #[test]
    fn test_error_cause_details() {
        let p = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        // Variants that carry a payload expose it as details
        assert_eq!(
            ErrorCause::Client(ClientError::Body("boom".into())).details(),
            Some("boom".into())
        );
        assert_eq!(
            ErrorCause::Client(ClientError::MalformedRequest("boom".into())).details(),
            Some("boom".into())
        );
        assert_eq!(
            ErrorCause::Client(ClientError::UnknownDomain(fqdn!("foo.bar"))).details(),
            Some("foo.bar".into())
        );
        assert_eq!(
            ErrorCause::Client(ClientError::DomainCanisterMismatch(p)).details(),
            Some(format!("The canister {p} is not served by this domain"))
        );
        assert_eq!(
            ErrorCause::Backend(BackendError::Dns("boom".into())).details(),
            Some("boom".into())
        );
        assert_eq!(
            ErrorCause::Canister(CanisterError::IdIncorrect("boom".into())).details(),
            Some("boom".into())
        );
        assert_eq!(
            ErrorCause::Other("boom".into()).details(),
            Some("boom".into())
        );
        assert_eq!(
            ErrorCause::RateLimited(RateLimitCause::BoundaryNode).details(),
            Some("boundary_node".into())
        );

        // Payload-free ones have nothing to show
        assert_eq!(
            ErrorCause::Client(ClientError::BodyTooLarge).details(),
            None
        );
        assert_eq!(ErrorCause::Backend(BackendError::Connect).details(), None);
        assert_eq!(ErrorCause::Canister(CanisterError::Frozen).details(), None);
        assert_eq!(ErrorCause::Denylisted.details(), None);
        assert_eq!(ErrorCause::LoadShed.details(), None);

        // `Canister::Error` details go via the client-facing type, not here
        assert_eq!(
            ErrorCause::Canister(CanisterError::Error("boom".into())).details(),
            None
        );
    }

    #[test]
    fn test_from_client_error() {
        assert_eq!(
            ErrorCause::from_client_error(HttpError::BodyTimedOut),
            ErrorCause::Client(ClientError::BodyTimeout)
        );
        assert_eq!(
            ErrorCause::from_client_error(HttpError::BodyTooBig),
            ErrorCause::Client(ClientError::BodyTooLarge)
        );
        assert_eq!(
            ErrorCause::from_client_error(HttpError::BodyReadingFailed("boom".into())),
            ErrorCause::Client(ClientError::Body("boom".into()))
        );

        // Anything else is on us, not the client
        assert!(matches!(
            ErrorCause::from_client_error(HttpError::NoProxyProtocolDetected),
            ErrorCause::Other(_)
        ));
    }

    #[test]
    fn test_from_backend_error() {
        assert_eq!(
            ErrorCause::from_backend_error(HttpError::BodyTimedOut),
            ErrorCause::Backend(BackendError::BodyTimeout)
        );
        assert_eq!(
            ErrorCause::from_backend_error(HttpError::BodyReadingFailed("boom".into())),
            ErrorCause::Backend(BackendError::Body("boom".into()))
        );

        // A client-side error class must not be misattributed to the backend
        assert!(matches!(
            ErrorCause::from_backend_error(HttpError::BodyTooBig),
            ErrorCause::Backend(BackendError::Other(_))
        ));
        assert!(matches!(
            ErrorCause::from_backend_error(HttpError::DnsError("boom".into())),
            ErrorCause::Backend(BackendError::Other(_))
        ));
    }

    /// Real errors arrive wrapped in several layers of `.context()`, so the
    /// mapping has to walk the whole chain rather than look at the top only.
    #[test]
    fn test_error_infer_walks_the_chain() {
        let err = anyhow::Error::new(rustls::Error::NoCertificatesPresented)
            .context("unable to establish TLS")
            .context("request failed");

        assert!(error_infer::<rustls::Error>(&err).is_some());
        assert_eq!(
            ErrorCause::from(err),
            ErrorCause::Backend(BackendError::TLSCert("no certificate presented".into()))
        );
    }

    /// `error_infer` downcasts, so a cause that was flattened into a string on the
    /// way up can no longer be classified - it degrades to a generic error.
    #[test]
    fn test_error_infer_needs_a_typed_cause() {
        let err = anyhow::anyhow!("TLS error: {}", rustls::Error::NoCertificatesPresented);

        assert!(error_infer::<rustls::Error>(&err).is_none());
        assert!(matches!(ErrorCause::from(err), ErrorCause::Other(_)));
    }

    #[test]
    fn test_from_anyhow_unknown() {
        assert!(matches!(
            ErrorCause::from(anyhow::anyhow!("just some error")),
            ErrorCause::Other(_)
        ));
    }

    #[test]
    fn test_bn_metadata_rate_limited() {
        // ic-boundary reports these with a suffix (e.g. `rate_limited_normal`),
        // all of which are ours-to-report as a boundary node rate limit.
        for cause in ["rate_limited", "rate_limited_normal", "rate_limited_foo"] {
            let mut hm = HeaderMap::new();
            hm.insert(X_IC_ERROR_CAUSE, HeaderValue::from_static("placeholder"));
            hm.insert(X_IC_ERROR_CAUSE, HeaderValue::from_str(cause).unwrap());
            let meta = BNResponseMetadata::from(&mut hm);

            assert_eq!(
                Option::<ErrorCause>::from(&meta),
                Some(ErrorCause::RateLimited(RateLimitCause::BoundaryNode)),
                "cause {cause}"
            );
        }
    }

    #[tokio::test]
    async fn test_bn_metadata_canister_id_from_context() {
        let canister_id = ic_bn_lib::principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        let context = RefCell::new(ErrorContext {
            canister_id: Some(canister_id),
            ..Default::default()
        });

        // The canister id isn't in the BN headers - it's taken from the request
        // context so the error page can name it.
        let error = ERROR_CONTEXT
            .scope(context, async {
                let mut hm = HeaderMap::new();
                hm.insert(X_IC_ERROR_CAUSE, hval!(CANISTER_ROUTE_NOT_FOUND));
                let meta = BNResponseMetadata::from(&mut hm);
                Option::<ErrorCause>::from(&meta)
            })
            .await;

        assert_eq!(
            error,
            Some(ErrorCause::Canister(CanisterError::RouteNotFound(Some(
                canister_id
            ))))
        );
    }

    #[test]
    fn test_bn_metadata_non_success_status_with_no_cause() {
        // A failing status without an error cause header isn't ours to interpret
        let mut hm = HeaderMap::new();
        let mut meta = BNResponseMetadata::from(&mut hm);
        meta.status = Some(StatusCode::BAD_GATEWAY);

        assert_eq!(Option::<ErrorCause>::from(&meta), None);
    }

    #[test]
    fn test_error_cause_to_client_facing() {
        // `NoRoutingTable` is internal - the client just sees a generic 500
        let e = ErrorClientFacing::from(&ErrorCause::NoRoutingTable);
        assert_eq!(e.to_string(), "internal_server_error");
        assert_eq!(e.data().status_code, StatusCode::INTERNAL_SERVER_ERROR);

        // The rate limit cause isn't leaked either
        let e = ErrorClientFacing::from(&ErrorCause::RateLimited(RateLimitCause::BoundaryNode));
        assert_eq!(e.to_string(), "rate_limited");
    }

    #[tokio::test]
    async fn test_rate_limit_cause_into_response() {
        let resp = ERROR_CONTEXT
            .scope(RefCell::default(), async {
                RateLimitCause::Normal.into_response()
            })
            .await;

        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
            "rate_limited"
        );
    }

    #[tokio::test]
    async fn test_error_cause_attached_to_response() {
        // Metrics & logging read the cause back off the response extensions
        let mut resp = ERROR_CONTEXT
            .scope(RefCell::default(), async {
                ErrorCause::Canister(CanisterError::Frozen).into_response()
            })
            .await;

        assert_eq!(
            resp.extensions_mut().remove::<ErrorCause>(),
            Some(ErrorCause::Canister(CanisterError::Frozen))
        );
    }

    /// Non-HTTP request types (i.e. the IC API) always get JSON, never a page.
    #[tokio::test]
    async fn test_api_requests_get_json() {
        let context = RefCell::new(ErrorContext {
            is_browser: true,
            request_type: RequestType::Api(ic_bn_lib::RequestType::QueryV2),
            authority: Some(fqdn!("icp-api.io")),
            ..Default::default()
        });

        let resp = ERROR_CONTEXT
            .scope(context, async {
                ErrorCause::SubnetUnavailable.into_response()
            })
            .await;

        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), CONTENT_TYPE_JSON);
    }
}
