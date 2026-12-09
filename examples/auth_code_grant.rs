//! # Authorization code grant
//!
//! Authorization code grant example (RFC 6749 section 4.1).
//!
//! Builds the authorization URL the user browses to, reads back the
//! redirected URL the user pastes, checks its state, then exchanges the
//! code for an access token on an `app!` catalogue.
//!
//! Inputs come from the environment or interactive prompts: CLIENT_ID,
//! REDIRECT_URI, SCOPE, AUTHORIZATION_URI and TOKEN_URI.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    env,
    io::{Write, stdin, stdout},
    sync::Arc,
};

use io_free_hosts::net::view::NetView;
use io_oauth::{
    client::{Oauth20Run, Oauth20Session},
    rfc6749::{
        access_token_request::*, auth_request::Oauth20AuthRequestParams,
        auth_response::Oauth20AuthParams, state::Oauth20State,
    },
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

    let redirect_uri = match env::var("REDIRECT_URI") {
        Ok(uri) => uri,
        Err(_) => read_line("Redirect URI?"),
    };

    let scope = match env::var("SCOPE") {
        Ok(scopes) => scopes,
        Err(_) => read_line("Scope?"),
    };

    let auth_uri: Url = match env::var("AUTHORIZATION_URI") {
        Ok(url) => url.parse().unwrap(),
        Err(_) => read_line("Authorization URL?").parse().unwrap(),
    };

    let token_uri: Url = match env::var("TOKEN_URI") {
        Ok(url) => url.parse().unwrap(),
        Err(_) => read_line("Token URL?").parse().unwrap(),
    };

    let state = Oauth20State::default();
    let auth_uri = Oauth20AuthRequestParams {
        client_id: client_id.as_str().into(),
        redirect_uri: Some(redirect_uri.clone().into()),
        scope: scope.split_whitespace().map(Into::into).collect(),
        state: Some(Cow::Borrowed(&state)),
        pkce_code_challenge: None,
        resource: Vec::new(),
        extras: BTreeMap::new(),
    }
    .build_url(&auth_uri);

    println!();
    println!("Navigate to the following URI: {auth_uri}");
    println!();

    let redirected_uri: Url = read_line("Redirected URI?").parse().unwrap();
    println!();

    let response_params = Oauth20AuthParams::from(&redirected_uri);

    let Oauth20AuthParams::Success(response_params) = response_params else {
        panic!("invalid response params");
    };

    if Some(Cow::Borrowed(&state)) != response_params.state {
        panic!("states mismatch");
    }

    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));
    let mut session = Oauth20Session::new(token_uri, client_id.as_str());

    let params = Oauth20AccessTokenRequestParams {
        code: response_params.code,
        redirect_uri: Some(redirect_uri.into()),
        client_id: client_id.into(),
        client_secret: None,
        pkce_code_verifier: None,
        resource: Vec::new(),
    };

    match app
        .oauth20_access_token_request(&mut session, params)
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
