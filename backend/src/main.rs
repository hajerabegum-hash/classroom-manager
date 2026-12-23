use classroom_manager::{bootstrap_admin, build_router, connect_database, seed_database_if_empty};
use std::{
    env,
    net::{Ipv4Addr, SocketAddr},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let environment = env::var("APP_ENV")
        .map_err(|_| "APP_ENV must be explicitly set to development or production")?;
    let production = environment.eq_ignore_ascii_case("production");
    if !production && !environment.eq_ignore_ascii_case("development") {
        return Err("APP_ENV must be explicitly set to development or production".into());
    }
    let database_url = match env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        Ok(_) => return Err("DATABASE_URL must not be empty".into()),
        Err(env::VarError::NotPresent) if !production => "sqlite://classroom.db".to_owned(),
        Err(env::VarError::NotPresent) => {
            return Err("DATABASE_URL must be set in production".into())
        }
        Err(error) => return Err(error.into()),
    };

    if env::args().any(|arg| arg == "seed") {
        if production {
            return Err("The development seed command is disabled in production".into());
        }
        let pool = connect_database(&database_url).await?;
        if seed_database_if_empty(&pool).await? {
            println!("Development seed data inserted.");
        } else {
            println!("Database already contains data; seed was skipped.");
        }
        return Ok(());
    }
    if env::args().any(|arg| arg == "bootstrap-admin") {
        let pool = connect_database(&database_url).await?;
        let username = env::var("BOOTSTRAP_ADMIN_USERNAME")
            .map_err(|_| "Set BOOTSTRAP_ADMIN_USERNAME for one-time administrator setup")?;
        let password = env::var("BOOTSTRAP_ADMIN_PASSWORD")
            .map_err(|_| "Set BOOTSTRAP_ADMIN_PASSWORD for one-time administrator setup")?;
        bootstrap_admin(&pool, &username, &password).await?;
        println!("Initial administrator account created.");
        return Ok(());
    }

    let auto_seed = match env::var("AUTO_SEED") {
        Ok(value) => parse_bool_config("AUTO_SEED", &value)?,
        Err(env::VarError::NotPresent) => false,
        Err(error) => return Err(error.into()),
    };

    let origins = env::var("FRONTEND_ORIGINS")
        .map_err(|_| "FRONTEND_ORIGINS must contain the exact trusted frontend origin(s)")?
        .split(',')
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if origins.is_empty() {
        return Err("FRONTEND_ORIGINS must contain at least one origin".into());
    }
    if production && origins.iter().any(|origin| !origin.starts_with("https://")) {
        return Err("Production FRONTEND_ORIGINS must use HTTPS".into());
    }
    let secure_cookies = match env::var("COOKIE_SECURE") {
        Ok(value) => parse_bool_config("COOKIE_SECURE", &value)?,
        Err(env::VarError::NotPresent) if !production => false,
        Err(env::VarError::NotPresent) => {
            return Err("COOKIE_SECURE must be set to true in production".into())
        }
        Err(error) => return Err(error.into()),
    };
    if production && !secure_cookies {
        return Err("COOKIE_SECURE must be true in production".into());
    }
    let server_addr = if production {
        None
    } else {
        optional_env("SERVER_ADDR")?
    };
    let port = optional_env("PORT")?;
    let address = resolve_server_address(production, server_addr.as_deref(), port.as_deref())?;

    let pool = connect_database(&database_url).await?;
    let app = build_router(pool.clone(), origins, secure_cookies)?;
    if auto_seed {
        if seed_database_if_empty(&pool).await? {
            println!("Empty database seeded with development sample data.");
        } else {
            println!("Database contains application data; automatic seed skipped.");
        }
    }

    let listener = tokio::net::TcpListener::bind(address).await?;
    println!("API listening on http://{address}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn optional_env(name: &str) -> Result<Option<String>, env::VarError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error),
    }
}

fn parse_bool_config(name: &str, value: &str) -> Result<bool, String> {
    value
        .parse::<bool>()
        .map_err(|_| format!("{name} must be either true or false"))
}

fn resolve_server_address(
    production: bool,
    server_addr: Option<&str>,
    port: Option<&str>,
) -> Result<SocketAddr, String> {
    if production {
        let port = parse_port(port.ok_or("PORT must be provided by the production host")?)?;
        return Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
    }

    if let Some(server_addr) = server_addr {
        return server_addr
            .parse::<SocketAddr>()
            .map_err(|_| "SERVER_ADDR must be a valid IP address and port".to_owned());
    }

    let port = match port {
        Some(port) => parse_port(port)?,
        None => 3000,
    };
    Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn parse_port(port: &str) -> Result<u16, String> {
    let port = port
        .parse::<u16>()
        .map_err(|_| "PORT must be a valid TCP port".to_owned())?;
    if port == 0 {
        return Err("PORT must be between 1 and 65535".to_owned());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_binds_to_render_port_and_ignores_server_addr() {
        assert_eq!(
            resolve_server_address(true, Some("127.0.0.1:3000"), Some("43127")).unwrap(),
            "0.0.0.0:43127".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn production_requires_port() {
        assert!(resolve_server_address(true, None, None).is_err());
    }

    #[test]
    fn local_server_keeps_development_fallbacks() {
        assert_eq!(
            resolve_server_address(false, None, None).unwrap(),
            "127.0.0.1:3000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_server_address(false, Some("127.0.0.1:4000"), Some("5000")).unwrap(),
            "127.0.0.1:4000".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn invalid_boolean_configuration_has_a_clear_error() {
        assert_eq!(
            parse_bool_config("AUTO_SEED", "sometimes").unwrap_err(),
            "AUTO_SEED must be either true or false"
        );
    }
}
