//! keylo mfa: set up a login's one-time code through a provider that can provision it (AWS IAM
//! today). See keylo_core::mfa. The provider creates and registers the device and hands back the
//! otpauth:// key Keylo stores on the login; the setup key never leaves Keylo.

use keylo_core::links;
use keylo_core::mfa::{self, MfaInput, MfaReady, TwoCodes};
use keylo_core::{access, types, Error};

use crate::args::{Args, CliResult};
use crate::terminal::info;
use crate::{fail, usage, Context};

pub fn mfa_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "help".into());
    match action.as_str() {
        "setup" => setup(c, args),
        "providers" | "list" => providers(),
        other => usage!("Unknown 'keylo mfa' action '{other}'. Try: setup NAME --provider aws, or providers."),
    }
}

/// The providers that can provision a one-time code.
fn providers() -> CliResult<i32> {
    for p in mfa::providers() {
        info(&format!("{}  ({})", p.display_name(), p.id()));
    }
    Ok(0)
}

fn setup(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "secret name")?;
    let provider_id = args.option("provider").unwrap_or_else(|| "aws".into());
    // Inputs come from flags, mapped to the provider's field ids.
    let mut input = MfaInput::new();
    if let Some(v) = args.option("profile") {
        input.insert("profile".into(), v);
    }
    if let Some(v) = args.option("user") {
        input.insert("user_name".into(), v);
    }
    if let Some(v) = args.option("device-name") {
        input.insert("device_name".into(), v);
    }
    args.throw_on_unknown(Some(2))?;

    let provider = mfa::find(&provider_id).ok_or_else(|| Error::msg(format!("No MFA provider '{provider_id}'. See: keylo mfa providers.")))?;

    // The login and its one-time code field.
    let found = c.store.find(&name)?.ok_or_else(|| Error::NotFound(name.clone()))?;
    c.refuse_app_only(&found)?;
    if links::is_linked(&found) {
        fail!("'{name}' is linked to another vault; Keylo doesn't keep one-time codes for linked secrets.");
    }
    let Some(t) = c.types.find(found.type_id.as_deref())? else {
        fail!("'{name}' is a plain secret. One-time codes belong to logins: keylo set {name} --type login first.")
    };
    let Some(field) = t.fields.iter().find(|f| f.kind == types::FieldKind::Totp).cloned() else {
        fail!("{} secrets have no one-time code field ('{name}' is one). Logins do, and custom types can.", t.name)
    };

    // "Keep 2FA codes separate": say so before anything is created at the provider.
    keylo_core::two_factor::check_add_code(&c.store, &found.name)?;

    // Preflight: is the provider's backend reachable and signed in?
    match provider.preflight(&input)? {
        MfaReady::Ready { summary } => info(&summary),
        MfaReady::NeedsSignIn { reason, command } => match command {
            Some(cmd) => fail!("{reason}\nSign in first, then try again: {cmd}"),
            None => fail!("{reason}"),
        },
    }

    // Writing the key to the login is a change to a secret: fresh presence check, never ambient.
    c.mutate_guard("provision a two-factor device")?;

    // Create the device, store its key on the login, then activate it.
    let draft = provider.begin(&input)?;
    let secret = c.store.get(&found.name)?;
    let mut fields = types::read_fields(&t, &found, &secret.value, false);
    fields.insert(field.id.clone(), draft.setup_key.to_string());
    let typed = types::typed_draft(&t, &found.name, &fields, found.category.clone(), found.notes.clone(), found.icon.clone(), found.color.clone())?;
    keylo_core::two_factor::save_checked(&c.store, &typed, Some(&found.name))?;

    let codes = TwoCodes::from_key(&draft.setup_key)?;
    provider.activate(&input, &draft, &codes)?;

    let _ = access::audit(&format!("mfa-setup ({})", provider.id()), std::slice::from_ref(&found.name), None, "you (cli)");
    info(&format!("{} '{name}' now produces one-time codes (keylo otp {name}).", draft.summary));
    Ok(0)
}
