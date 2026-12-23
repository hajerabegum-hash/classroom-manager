use classroom_manager::{
    bootstrap_admin, build_router, connect_database, seed_database, seed_database_if_empty,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let environment = std::env::var("APP_ENV")
        .map_err(|_| "APP_ENV must be explicitly set to development or production")?;
    let production = environment.eq_ignore_ascii_case("production");
    if !production && !environment.eq_ignore_ascii_case("development") {
        return Err("APP_ENV must be explicitly set to development or production".into());
    }
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://classroom.db".to_owned());
    let pool = connect_database(&database_url).await?;

    if std::env::args().any(|arg| arg == "seed") {
        if production {
            return Err("The development seed command is disabled in production".into());
        }
        seed_database(&pool).await?;
        println!("Seed data is ready.");
        return Ok(());
    }
    if std::env::args().any(|arg| arg == "bootstrap-admin") {
        let username = std::env::var("BOOTSTRAP_ADMIN_USERNAME")
            .map_err(|_| "Set BOOTSTRAP_ADMIN_USERNAME for one-time administrator setup")?;
        let password = std::env::var("BOOTSTRAP_ADMIN_PASSWORD")
            .map_err(|_| "Set BOOTSTRAP_ADMIN_PASSWORD for one-time administrator setup")?;
        bootstrap_admin(&pool, &username, &password).await?;
        println!("Initial administrator account created.");
        return Ok(());
    }

    let auto_seed = std::env::var("AUTO_SEED")
        .unwrap_or_else(|_| "false".to_owned())
        .parse::<bool>()?;
    if production && auto_seed {
        return Err("AUTO_SEED is disabled in production".into());
    }
    if auto_seed && seed_database_if_empty(&pool).await? {
        println!("Empty database seeded with development sample data.");
    }

    let origins = std::env::var("FRONTEND_ORIGINS")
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
    let secure_cookies = match std::env::var("COOKIE_SECURE") {
        Ok(value) => value.parse::<bool>()?,
        Err(std::env::VarError::NotPresent) => production,
        Err(error) => return Err(error.into()),
    };
    if production && !secure_cookies {
        return Err("COOKIE_SECURE must be true in production".into());
    }
    let app = build_router(pool, origins, secure_cookies)?;
    let default_address = if production {
        "0.0.0.0:10000"
    } else {
        "127.0.0.1:3000"
    };
    let address = match std::env::var("SERVER_ADDR") {
        Ok(address) => address,
        Err(std::env::VarError::NotPresent) => match std::env::var("PORT") {
            Ok(port) => format!("0.0.0.0:{port}"),
            Err(std::env::VarError::NotPresent) => default_address.to_owned(),
            Err(error) => return Err(error.into()),
        },
        Err(error) => return Err(error.into()),
    };
    let listener = tokio::net::TcpListener::bind(&address).await?;
    println!("API listening on http://{address}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}
