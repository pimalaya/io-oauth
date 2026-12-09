//! # Device authorization grant
//!
//! Device authorization grant example (RFC 8628).
//!
//! Requests a device and user code pair, shows the user where to enter
//! the code, then polls the token endpoint until the user completes the
//! flow, the catalogue's time module sleeping between polls.
//!
//! Inputs come from the environment or interactive prompts: CLIENT_ID,
//! SCOPE, DEVICE_AUTHORIZATION_URI and TOKEN_URI.

use std::{
    env,
    io::{Write, stdin, stdout},
    sync::Arc,
};

use io_free_hosts::net::view::NetView;
use io_oauth::{
    client::{Oauth20Run, Oauth20Session},
    rfc8628::auth::*,
};
use secrecy::ExposeSecret;
use url::Url;

io_free::app! {
    net: io_free_hosts::net::std;
    env: io_free_hosts::env::std;
    time: io_free_hosts::time::std;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() {
    env_logger::init();

    let client_id = match env::var("CLIENT_ID") {
        Ok(id) => id,
        Err(_) => read_line("Client ID?"),
    };

    let scope = match env::var("SCOPE") {
        Ok(scopes) => scopes,
        Err(_) => read_line("Scope?"),
    };

    let device_auth_uri: Url = match env::var("DEVICE_AUTHORIZATION_URI") {
        Ok(url) => url.parse().unwrap(),
        Err(_) => read_line("Device authorization URL?").parse().unwrap(),
    };

    let token_uri: Url = match env::var("TOKEN_URI") {
        Ok(url) => url.parse().unwrap(),
        Err(_) => read_line("Token URL?").parse().unwrap(),
    };

    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));
    let mut session = Oauth20Session::new(token_uri, client_id.as_str());

    let params = Oauth20DeviceAuthRequestParams {
        client_id: client_id.as_str().into(),
        scope: scope.split_whitespace().map(Into::into).collect(),
    };

    let device = match app
        .oauth20_device_auth_request(&mut session, &device_auth_uri, params)
        .unwrap()
    {
        Ok(device) => device,
        Err(err) => panic!("device authorization error: {err:?}"),
    };

    println!();
    println!(
        "Navigate to {} and enter the code {}",
        device.verification_uri, device.user_code
    );
    if let Some(uri) = &device.verification_uri_complete {
        println!("Or navigate directly to {uri}");
    }
    println!();

    match app
        .oauth20_device_access_token_await(&mut session, &device)
        .unwrap()
    {
        Ok(res) => {
            println!("access token: {:?}", res.access_token.expose_secret());
            println!();

            match res.refresh_token {
                Some(token) => println!("refresh token: {:?}", token.expose_secret()),
                None => println!("no refresh token"),
            };
        }
        Err(err) => {
            panic!("get access token error: {err:?}");
        }
    }
}

fn read_line(prompt: &str) -> String {
    print!("{prompt} ");
    stdout().flush().unwrap();

    let mut line = String::new();
    stdin().read_line(&mut line).unwrap();

    line.trim().to_owned()
}
