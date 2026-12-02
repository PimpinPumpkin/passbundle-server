use std::{env::consts::EXE_SUFFIX, str::FromStr};

use chrono::NaiveDateTime;
use lettre::{
    Address, AsyncSendmailTransport, AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{Attachment, Body, Mailbox, Message, MultiPart, SinglePart},
    transport::smtp::authentication::{Credentials, Mechanism as SmtpAuthMechanism},
    transport::smtp::client::{Tls, TlsParameters},
    transport::smtp::extension::ClientId,
};
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};

use crate::{
    CONFIG,
    api::EmptyResult,
    auth::{
        encode_jwt, generate_delete_claims, generate_emergency_access_invite_claims, generate_invite_claims,
        generate_verify_email_claims,
    },
    db::models::{Device, DeviceType, EmergencyAccessId, MembershipId, OrganizationId, User, UserId},
    error::Error,
    util::upcase_first,
};

fn sendmail_transport() -> AsyncSendmailTransport<Tokio1Executor> {
    if let Some(command) = CONFIG.sendmail_command() {
        AsyncSendmailTransport::new_with_command(command)
    } else {
        AsyncSendmailTransport::new_with_command(format!("sendmail{EXE_SUFFIX}"))
    }
}

fn smtp_transport() -> AsyncSmtpTransport<Tokio1Executor> {
    use std::time::Duration;
    let host = CONFIG.smtp_host().unwrap();

    let smtp_client = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host.as_str())
        .port(CONFIG.smtp_port())
        .timeout(Some(Duration::from_secs(u64::from(CONFIG.smtp_timeout()))));

    // Determine security
    let smtp_client = if CONFIG.smtp_security() == *"off" {
        smtp_client
    } else {
        let mut tls_parameters = TlsParameters::builder(host);
        if CONFIG.smtp_accept_invalid_hostnames() {
            tls_parameters = tls_parameters.dangerous_accept_invalid_hostnames(true);
        }
        if CONFIG.smtp_accept_invalid_certs() {
            tls_parameters = tls_parameters.dangerous_accept_invalid_certs(true);
        }
        let tls_parameters = tls_parameters.build().unwrap();

        if CONFIG.smtp_security() == *"force_tls" {
            smtp_client.tls(Tls::Wrapper(tls_parameters))
        } else {
            smtp_client.tls(Tls::Required(tls_parameters))
        }
    };

    let smtp_client = match (CONFIG.smtp_username(), CONFIG.smtp_password()) {
        (Some(user), Some(pass)) => smtp_client.credentials(Credentials::new(user, pass)),
        _ => smtp_client,
    };

    let smtp_client = match CONFIG.helo_name() {
        Some(helo_name) => smtp_client.hello_name(ClientId::Domain(helo_name)),
        None => smtp_client,
    };

    let smtp_client = match CONFIG.smtp_auth_mechanism() {
        Some(mechanism) => {
            let allowed_mechanisms = [SmtpAuthMechanism::Plain, SmtpAuthMechanism::Login, SmtpAuthMechanism::Xoauth2];
            let mut selected_mechanisms = vec![];
            for wanted_mechanism in mechanism.split(',') {
                for m in &allowed_mechanisms {
                    if m.to_string().to_lowercase()
                        == wanted_mechanism.trim_matches(|c| c == '"' || c == '\'' || c == ' ').to_lowercase()
                    {
                        selected_mechanisms.push(*m);
                    }
                }
            }

            if selected_mechanisms.is_empty() {
                // Only show a warning, and return without setting an actual authentication mechanism
                warn!("No valid SMTP Auth mechanism found for '{mechanism}', using default values");
                smtp_client
            } else {
                smtp_client.authentication(selected_mechanisms)
            }
        }
        _ => smtp_client,
    };

    smtp_client.build()
}

// This will sanitize the string values by stripping all the html tags to prevent XSS and HTML Injections
fn sanitize_data(data: &mut serde_json::Value) {
    use regex::Regex;
    use std::sync::LazyLock;
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());

    match data {
        serde_json::Value::String(s) => *s = RE.replace_all(s, "").to_string(),
        serde_json::Value::Object(obj) => {
            for d in obj.values_mut() {
                sanitize_data(d);
            }
        }
        serde_json::Value::Array(arr) => {
            for d in arr.iter_mut() {
                sanitize_data(d);
            }
        }
        _ => {}
    }
}

fn get_text(template_name: &'static str, data: serde_json::Value) -> Result<(String, String, String), Error> {
    let mut data = data;
    sanitize_data(&mut data);
    let (subject_html, body_html) = get_template(&format!("{template_name}.html"), &data)?;
    let (_subject_text, body_text) = get_template(template_name, &data)?;
    Ok((subject_html, body_html, body_text))
}

fn get_template(template_name: &str, data: &serde_json::Value) -> Result<(String, String), Error> {
    let text = CONFIG.render_template(template_name, data)?;
    let mut text_split = text.split("<!---------------->");

    let subject = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain subject")
    };

    let body = if let Some(s) = text_split.next() {
        s.trim().to_owned()
    } else {
        err!("Template doesn't contain body")
    };

    if text_split.next().is_some() {
        err!("Template contains more than one body");
    }

    Ok((subject, body))
}

pub async fn send_password_hint(address: &str, hint: Option<String>) -> EmptyResult {
    let template_name = if hint.is_some() {
        "email/pw_hint_some"
    } else {
        "email/pw_hint_none"
    };

    let (subject, body_html, body_text) = get_text(
        template_name,
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "hint": hint,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_delete_account(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_delete_claims(user_id.to_string())?;
    let delete_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/delete_account",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": delete_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_verify_email(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id)?;
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/verify_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_register_verify_email(email: &str, token: &str) -> EmptyResult {
    let mut query = url::Url::parse("https://query.builder").unwrap();
    query.query_pairs_mut().append_pair("email", email).append_pair("token", token).append_pair("fromEmail", "true");
    let Some(query_string) = query.query() else {
        err!("Failed to build verify URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/register_verify_email",
        json!({
            // `url.Url` would place the anchor `#` after the query parameters
            "url": format!("{}/#/finish-signup/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "email": email,
        }),
    )?;

    send_email(email, &subject, body_html, body_text).await
}

pub async fn send_welcome(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/welcome",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_welcome_must_verify(address: &str, user_id: &UserId) -> EmptyResult {
    let claims = generate_verify_email_claims(user_id)?;
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/welcome_must_verify",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_id": user_id,
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_2fa_removed_from_org(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/send_2fa_removed_from_org",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_single_org_removed_from_org(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/send_single_org_removed_from_org",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

// Keykeeper: expire_hours is the organization's invitation lifetime, which the
// email states. See DESIGN.md, "Joining". With member_health (the
// organization has "Members' own passwords" on), it also says its admins will
// see how many of the person's own passwords are weak, reused, or exposed.
// See DESIGN.md, "Members' own passwords".
pub async fn send_invite(
    user: &User,
    org_id: OrganizationId,
    member_id: MembershipId,
    org_name: &str,
    invited_by_email: Option<String>,
    expire_hours: i64,
    member_health: bool,
) -> EmptyResult {
    let claims = generate_invite_claims(
        user.uuid.clone(),
        user.email.clone(),
        org_id.clone(),
        member_id.clone(),
        invited_by_email,
        expire_hours,
    )?;
    let invite_token = encode_jwt(&claims);
    let mut query = url::Url::parse("https://query.builder").unwrap();
    {
        let mut query_params = query.query_pairs_mut();
        query_params
            .append_pair("email", &user.email)
            .append_pair("organizationName", org_name)
            .append_pair("organizationId", &org_id)
            .append_pair("organizationUserId", &member_id)
            .append_pair("token", &invite_token);

        if CONFIG.sso_enabled() && CONFIG.sso_only() {
            query_params.append_pair("orgSsoIdentifier", &org_id);
        }

        // The web vault requires both of these parameters to be present.
        // If either is missing it rejects the invite client-side, before any
        // request reaches the server, showing only "Unable to accept invitation".
        query_params.append_pair("initOrganization", "false");

        let org_user_has_existing_user = if user.private_key.is_some() {
            "true"
        } else {
            "false"
        };
        query_params.append_pair("orgUserHasExistingUser", org_user_has_existing_user);
    }

    let Some(query_string) = query.query() else {
        err!("Failed to build invite URL query parameters")
    };

    // `url.Url` would place the anchor `#` after the query parameters
    let url = format!("{}/#/accept-organization/?{query_string}", CONFIG.domain());
    let (subject, body_html, body_text) = invite_text(&url, org_name, expire_hours, member_health)?;

    send_email(&user.email, &subject, body_html, body_text).await
}

/// Keykeeper: an invitation's subject and its HTML and plain text.
fn invite_text(
    url: &str,
    org_name: &str,
    expire_hours: i64,
    member_health: bool,
) -> Result<(String, String, String), Error> {
    get_text(
        "email/send_org_invite",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
            "expires_in": lifetime_words(expire_hours),
            "member_health": member_health,
        }),
    )
}

/// Keykeeper: an invitation's lifetime in words: "2 hours", "1 day", "5 days".
pub fn lifetime_words(hours: i64) -> String {
    if hours % 24 == 0 {
        let days = hours / 24;
        format!(
            "{days} day{}",
            if days == 1 {
                ""
            } else {
                "s"
            }
        )
    } else {
        format!(
            "{hours} hour{}",
            if hours == 1 {
                ""
            } else {
                "s"
            }
        )
    }
}

/// Keykeeper: an invitation to join an MSP's staff, for someone who may not
/// have an account yet.
pub async fn send_msp_invite(address: &str, msp_name: &str, role: &str, invited_by: &str, url: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_msp_invite",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "msp_name": msp_name,
            "role": role,
            "invited_by": invited_by,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: how someone joined an organization, for the email about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinedWith {
    /// They accepted an emailed invitation.
    Invitation,
    /// With an install command: an MSP's (`provider`), or the company's own.
    InstallCommand {
        provider: bool,
    },
    /// With a family's invite link.
    InviteLink,
}

/// Keykeeper: someone joined an organization, by accepting an invitation,
/// with an install command, or with a family's invite link. Where joining is
/// automatic nobody confirms them, so this is how the inviter or the
/// organization's owners hear of it; where an owner or admin approves joiners
/// (`approve`), it says to.
pub async fn send_member_joined(
    address: &str,
    new_user_email: &str,
    org_name: &str,
    org_id: &OrganizationId,
    how: JoinedWith,
    approve: bool,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_member_joined",
        json!({
            "url": format!("{}/#/organizations/{org_id}/members", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "email": new_user_email,
            "org_name": org_name,
            "install": matches!(how, JoinedWith::InstallCommand { .. }),
            "provider": matches!(how, JoinedWith::InstallCommand { provider: true }),
            "link": how == JoinedWith::InviteLink,
            "approve": approve,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: a place an organization's or MSP's events are sent kept
/// failing, or its secrets can't be read anymore, so the server stopped
/// sending there until someone fixes it and turns it back on.
pub async fn send_event_stream_paused(
    address: &str,
    scope_name: &str,
    destination_name: &str,
    reason: &str,
    url: &str,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_event_stream_paused",
        json!({
            "url": url,
            "img_src": CONFIG._smtp_img_src(),
            "scope_name": scope_name,
            "destination_name": destination_name,
            "reason": reason,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: a plan's reminder (DESIGN.md, "What happens when payment
/// stops"): a trial that's about to end, or a renewing plan whose grace is
/// about to end or has. The words are the job's (`keykeeper_plan_clock.rs`).
pub async fn send_plan_reminder(address: &str, subject: &str, paragraphs: &[String]) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_plan_reminder",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "subject": subject,
            "paragraphs": paragraphs,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: an account was linked to an organization's single sign-on, so
/// a link nobody expected is seen (DESIGN.md, "Sign in with Microsoft Entra ID").
pub async fn send_sso_linked(address: &str, org_name: &str, microsoft_email: Option<&str>) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/keykeeper_sso_linked",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
            "microsoft_email": microsoft_email,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite(
    address: &str,
    user_id: UserId,
    emer_id: EmergencyAccessId,
    grantor_name: &str,
    grantor_email: &str,
) -> EmptyResult {
    let claims = generate_emergency_access_invite_claims(
        user_id,
        String::from(address),
        emer_id.clone(),
        String::from(grantor_name),
        String::from(grantor_email),
    )?;

    // Build the query here to ensure proper escaping
    let mut query = url::Url::parse("https://query.builder").unwrap();
    {
        let mut query_params = query.query_pairs_mut();
        query_params
            .append_pair("id", &emer_id.to_string())
            .append_pair("name", grantor_name)
            .append_pair("email", address)
            .append_pair("token", &encode_jwt(&claims));
    }

    let Some(query_string) = query.query() else {
        err!("Failed to build emergency invite URL query parameters")
    };

    let (subject, body_html, body_text) = get_text(
        "email/send_emergency_access_invite",
        json!({
            // `url.Url` would place the anchor `#` after the query parameters
            "url": format!("{}/#/accept-emergency/?{query_string}", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_accepted(address: &str, grantee_email: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_accepted",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_email": grantee_email,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_confirmed(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_confirmed",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_approved(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_approved",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_initiated(
    address: &str,
    grantee_name: &str,
    atype: &str,
    wait_time_days: &i32,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_initiated",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
            "wait_time_days": wait_time_days,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_reminder(
    address: &str,
    grantee_name: &str,
    atype: &str,
    days_left: &str,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_reminder",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
            "days_left": days_left,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_rejected(address: &str, grantor_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_rejected",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_timed_out(address: &str, grantee_name: &str, atype: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_timed_out",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "grantee_name": grantee_name,
            "atype": atype,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_accepted(new_user_email: &str, address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/invite_accepted",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "email": new_user_email,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_confirmed(address: &str, org_name: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/invite_confirmed",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_new_device_logged_in(address: &str, ip: &str, dt: &NaiveDateTime, device: &Device) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    // Keykeeper: roughly where it came from, from this server's own database
    // file, and who to credit for it (DESIGN.md, "New-device check").
    let place = location_fields(ip);
    let (subject, body_html, body_text) = get_text(
        "email/new_device_logged_in",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(&device.name),
            "device_type": DeviceType::from_i32(device.atype).to_string(),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "location": place.location,
            "location_source": place.source,
            "location_source_url": place.source_url,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

/// Keykeeper: where an address is, for the new-device emails, from the
/// server's own location database (crate::keykeeper_location; DESIGN.md,
/// "Where a sign-in comes from").
#[derive(Debug, PartialEq, Eq)]
struct MailLocation {
    /// "Berlin, Germany", or None for an address the database can't place.
    location: Option<String>,
    /// Whether the server has a location database. Without one, an email
    /// shows the address alone, with no "Where" line and no credit.
    database: bool,
    /// Who to credit, and their address: only beside a place.
    source: Option<String>,
    source_url: Option<String>,
}

fn location_fields(ip: &str) -> MailLocation {
    mail_location(crate::keykeeper_location::shown(ip))
}

/// What `keykeeper_location::shown` said (the place, and the credit, which
/// is there whenever the server has a database), for an email.
fn mail_location((location, source): (Option<String>, Option<serde_json::Value>)) -> MailLocation {
    let database = location.is_some() || source.is_some();
    let source = location.as_ref().and(source);
    MailLocation {
        source: source.as_ref().and_then(|s| s["name"].as_str().map(str::to_owned)),
        source_url: source.as_ref().and_then(|s| s["url"].as_str().map(str::to_owned)),
        location,
        database,
    }
}

/// Keykeeper: the new-device check's emails (DESIGN.md, "New-device check"):
/// a code to sign in with when no device can approve; that a sign-in was
/// denied; and that someone asked for a code by email instead of approving
/// it from a device. Each names the device, where it came from, and when.
#[derive(Clone, Copy)]
pub enum NewDeviceMail<'a> {
    Code(&'a str),
    Denied {
        wrong_number: bool,
    },
    Waiting {
        email_after: &'a NaiveDateTime,
    },
}

pub async fn send_new_device_check(
    address: &str,
    mail: NewDeviceMail<'_>,
    device: &str,
    ip: &str,
    dt: &NaiveDateTime,
) -> EmptyResult {
    let (subject, body_html, body_text) = new_device_check_text(mail, device, ip, dt, &location_fields(ip))?;
    send_email(address, &subject, body_html, body_text).await
}

fn new_device_check_text(
    mail: NewDeviceMail<'_>,
    device: &str,
    ip: &str,
    dt: &NaiveDateTime,
    place: &MailLocation,
) -> Result<(String, String, String), Error> {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let mut data = json!({
        "url": CONFIG.domain(),
        "img_src": CONFIG._smtp_img_src(),
        "ip": ip,
        "device": device,
        "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        "location": place.location,
        "location_database": place.database,
        "location_source": place.source,
        "location_source_url": place.source_url,
    });
    let template = match mail {
        NewDeviceMail::Code(code) => {
            data["code"] = json!(code);
            "email/keykeeper_new_device_code"
        }
        NewDeviceMail::Denied {
            wrong_number,
        } => {
            data["wrong_number"] = json!(wrong_number);
            "email/keykeeper_new_device_denied"
        }
        NewDeviceMail::Waiting {
            email_after,
        } => {
            data["email_after"] = json!(crate::util::format_naive_datetime_local(email_after, fmt));
            "email/keykeeper_new_device_waiting"
        }
    };
    get_text(template, data)
}

pub async fn send_recover_twofactor(address: &str, ip: &str, dt: &NaiveDateTime) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/recover_twofactor",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_incomplete_2fa_login(
    address: &str,
    ip: &str,
    dt: &NaiveDateTime,
    device_name: &str,
    device_type: &str,
) -> EmptyResult {
    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/incomplete_2fa_login",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "ip": ip,
            "device_name": upcase_first(device_name),
            "device_type": device_type,
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "time_limit": CONFIG.incomplete_2fa_time_limit(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/twofactor_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_existing(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_existing",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email_invited(address: &str, acting_address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/change_email_invited",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "existing_address": address,
            "acting_address": acting_address,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_sso_change_email(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/sso_change_email",
        json!({
            "url": format!("{}/#/settings/account", CONFIG.domain()),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_test(address: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/smtp_test",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_admin_account_recovery(
    address: &str,
    user_name: &str,
    org_name: &str,
    reset_password: bool,
    reset_2fa: bool,
    fallback_2fa_email: bool,
) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/admin_account_recovery",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "user_name": user_name,
            "org_name": org_name,
            "reset_password": reset_password,
            "reset_2fa": reset_2fa,
            "fallback_2fa_email": fallback_2fa_email,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_protected_action_token(address: &str, token: &str) -> EmptyResult {
    let (subject, body_html, body_text) = get_text(
        "email/protected_action",
        json!({
            "url": CONFIG.domain(),
            "img_src": CONFIG._smtp_img_src(),
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

async fn send_with_selected_transport(email: Message) -> EmptyResult {
    if CONFIG.use_sendmail() {
        match sendmail_transport().send(email).await {
            Ok(()) => Ok(()),
            // Match some common errors and make them more user friendly
            Err(e) => {
                if e.is_client() {
                    debug!("Sendmail client error: {e:?}");
                    err!(format!("Sendmail client error: {e}"));
                } else if e.is_response() {
                    debug!("Sendmail response error: {e:?}");
                    err!(format!("Sendmail response error: {e}"));
                }
                debug!("Sendmail error: {e:?}");
                err!(format!("Sendmail error: {e}"));
            }
        }
    } else {
        match smtp_transport().send(email).await {
            Ok(_) => Ok(()),
            // Match some common errors and make them more user friendly
            Err(e) => {
                if e.is_client() {
                    debug!("SMTP client error: {e:#?}");
                    err!(format!("SMTP client error: {e}"));
                } else if e.is_transient() {
                    debug!("SMTP 4xx error: {e:#?}");
                    err!(format!("SMTP 4xx error: {e}"));
                } else if e.is_permanent() {
                    debug!("SMTP 5xx error: {e:#?}");
                    let mut msg = e.to_string();
                    // Add a special check for 535 to add a more descriptive message
                    if msg.contains("(535)") {
                        msg = format!("{msg} - Authentication credentials invalid");
                    }
                    err!(format!("SMTP 5xx error: {msg}"));
                } else if e.is_timeout() {
                    debug!("SMTP timeout error: {e:#?}");
                    err!(format!("SMTP timeout error: {e}"));
                } else if e.is_tls() {
                    debug!("SMTP encryption error: {e:#?}");
                    err!(format!("SMTP encryption error: {e}"));
                }
                debug!("SMTP error: {e:#?}");
                err!(format!("SMTP error: {e}"));
            }
        }
    }
}

async fn send_email(address: &str, subject: &str, body_html: String, body_text: String) -> EmptyResult {
    let smtp_from = Address::from_str(&CONFIG.smtp_from())?;

    let body = if CONFIG.smtp_embed_images() {
        let logo_gray_body = Body::new(crate::api::STATIC_FILES["logo-gray.png"].bytes.to_vec());
        let mail_github_body = Body::new(crate::api::STATIC_FILES["mail-github.png"].bytes.to_vec());
        MultiPart::alternative().singlepart(SinglePart::plain(body_text)).multipart(
            MultiPart::related()
                .singlepart(SinglePart::html(body_html))
                .singlepart(
                    Attachment::new_inline(String::from("logo-gray.png"))
                        .body(logo_gray_body, "image/png".parse().unwrap()),
                )
                .singlepart(
                    Attachment::new_inline(String::from("mail-github.png"))
                        .body(mail_github_body, "image/png".parse().unwrap()),
                ),
        )
    } else {
        MultiPart::alternative_plain_html(body_text, body_html)
    };

    let email = build_message(smtp_from, address, subject, body)?;

    send_with_selected_transport(email).await
}

// Keykeeper: apart from sending, so the tests can read who a message goes to and what's in it.
fn build_message(smtp_from: Address, address: &str, subject: &str, body: MultiPart) -> Result<Message, Error> {
    Ok(Message::builder()
        .message_id(Some(format!("<{}@{}>", crate::util::get_uuid(), smtp_from.domain())))
        .to(Mailbox::new(None, Address::from_str(address)?))
        .from(Mailbox::new(Some(CONFIG.smtp_from_name()), smtp_from))
        .subject(subject)
        .multipart(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEN: &str = "Admins at Harbor Dental will see how many of your own passwords are weak, reused, or exposed. Never which ones.";

    #[test]
    fn an_invitation_says_when_admins_will_see_how_many_of_the_persons_passwords_are_weak() {
        let url = "https://vault.example.test/#/accept-organization/?token=t";
        let (subject, html, text) = invite_text(url, "Harbor Dental", 120, true).unwrap();
        assert_eq!(subject, "Join Harbor Dental");
        assert!(text.contains(SEEN), "{text}");
        assert!(html.contains(SEEN), "{html}");
        // Once each, and nothing about which passwords.
        assert_eq!(text.matches("Never which ones").count(), 1, "{text}");
        assert_eq!(html.matches("Never which ones").count(), 1, "{html}");
        assert!(text.contains("This invitation works for 5 days."), "{text}");

        // With the setting off, the invitation says nothing of it.
        let (_, html, text) = invite_text(url, "Harbor Dental", 120, false).unwrap();
        for body in [&html, &text] {
            assert!(!body.contains("Admins at"), "{body}");
            assert!(!body.contains("weak, reused, or exposed"), "{body}");
        }
        assert!(text.contains("You have been invited to join the *Harbor Dental* organization."), "{text}");
        assert!(text.contains(&format!("Click here to join: {url}")), "{text}");
    }

    fn message_to(address: &str, subject: &str, text: &str) -> Message {
        let body = MultiPart::alternative_plain_html(text.to_owned(), format!("<p>{text}</p>"));
        build_message("no-reply@example.test".parse().unwrap(), address, subject, body).unwrap()
    }

    /// The server takes an address with a quoted local part, to sign up with
    /// or to invite. Without its quotes it can be someone else's address, so
    /// the email must go to it exactly as written. lettre before 0.11.24 sent
    /// it to the address without them (RUSTSEC-2026-0563).
    #[test]
    fn email_to_a_quoted_address_goes_to_exactly_that_address() {
        for address in [r#""dana "@example.com"#, r#""dana"@example.com"#, r#""da\na"@example.com"#, "dana@example.com"]
        {
            assert!(crate::util::is_valid_email(address), "{address}");
            let message = message_to(address, "Verify your email", "Hello");
            let to: Vec<String> = message.envelope().to().iter().map(ToString::to_string).collect();
            assert_eq!(to, [address]);
        }
    }

    /// A name or a password hint can have a bare carriage return in it, which
    /// some mail servers take as the end of a line. Sent as it is, a line
    /// with only a dot after one could end the message early, and what
    /// follows could be read as commands. email-encoding before 0.4.3, which
    /// lettre encodes messages with, left it as it was (RUSTSEC-2026-0561).
    #[test]
    fn a_bare_carriage_return_never_reaches_the_mail_server() {
        let name = "Harbor\r.\rMAIL FROM:<a@example.com>\r\nDental\n.\nNorth";
        let message = message_to("dana@example.com", &format!("Join {name}"), &format!("Join {name}")).formatted();
        for (i, byte) in message.iter().enumerate() {
            match byte {
                b'\r' => assert_eq!(message.get(i + 1), Some(&b'\n'), "a bare carriage return at {i}"),
                b'\n' => assert_eq!(i.checked_sub(1).map(|i| message[i]), Some(b'\r'), "a bare line feed at {i}"),
                _ => {}
            }
        }
    }

    /// Where a new device's sign-in comes from, in its emails: the place
    /// with the database's credit; "Unknown location" for an address the
    /// database can't place; and without a location database, the address
    /// alone (DESIGN.md, "Where a sign-in comes from").
    #[test]
    fn a_new_device_email_shows_where_only_with_a_location_database() {
        use crate::keykeeper_location::{shown_from, tests::TestFile};
        let file = TestFile::new("mail");
        let missing = file.path().with_file_name("missing.mmdb");

        let placed = mail_location(shown_from(file.path(), "203.0.113.7"));
        assert_eq!(
            placed,
            MailLocation {
                location: Some("Berlin, Germany".into()),
                database: true,
                source: Some("IP Geolocation by DB-IP".into()),
                source_url: Some("https://db-ip.com".into()),
            }
        );
        let unplaced = mail_location(shown_from(file.path(), "10.1.2.3"));
        assert_eq!(
            unplaced,
            MailLocation {
                location: None,
                database: true,
                source: None,
                source_url: None,
            }
        );
        let without = mail_location(shown_from(&missing, "203.0.113.7"));
        assert_eq!(
            without,
            MailLocation {
                location: None,
                database: false,
                source: None,
                source_url: None,
            }
        );

        let dt = chrono::NaiveDate::from_ymd_opt(2026, 11, 19).unwrap().and_hms_opt(12, 0, 0).unwrap();
        let mails = || {
            [
                NewDeviceMail::Code("12345678"),
                NewDeviceMail::Denied {
                    wrong_number: true,
                },
                NewDeviceMail::Waiting {
                    email_after: &dt,
                },
            ]
        };
        for mail in mails() {
            let place = mail_location(shown_from(file.path(), "203.0.113.7"));
            let (_, html, text) =
                new_device_check_text(mail, "Web vault in Firefox", "203.0.113.7", &dt, &place).unwrap();
            assert!(text.contains("* Where: Berlin, Germany (address 203.0.113.7)"), "{text}");
            assert!(text.contains("IP Geolocation by DB-IP (https://db-ip.com)"), "{text}");
            assert!(html.contains("<b>Where:</b> Berlin, Germany (address 203.0.113.7)"), "{html}");
            assert!(html.contains(r#"<a href="https://db-ip.com">IP Geolocation by DB-IP</a>"#), "{html}");
            assert!(!text.contains("* Address:"), "{text}");
        }
        for mail in mails() {
            let place = mail_location(shown_from(file.path(), "10.1.2.3"));
            let (_, html, text) = new_device_check_text(mail, "Web vault in Firefox", "10.1.2.3", &dt, &place).unwrap();
            assert!(text.contains("* Where: Unknown location (address 10.1.2.3)"), "{text}");
            assert!(html.contains("<b>Where:</b> Unknown location (address 10.1.2.3)"), "{html}");
            for body in [&text, &html] {
                assert!(!body.contains("DB-IP"), "{body}");
            }
        }
        for mail in mails() {
            let place = mail_location(shown_from(&missing, "203.0.113.7"));
            let (_, html, text) =
                new_device_check_text(mail, "Web vault in Firefox", "203.0.113.7", &dt, &place).unwrap();
            assert!(text.contains("* Address: 203.0.113.7"), "{text}");
            assert!(html.contains("<b>Address:</b> 203.0.113.7"), "{html}");
            for body in [&text, &html] {
                assert!(!body.contains("Where:"), "{body}");
                assert!(!body.contains("Unknown location"), "{body}");
                assert!(!body.contains("DB-IP"), "{body}");
            }
        }
    }
}
