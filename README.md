# securecloud

# auth-service

*Version française : [README.fr.md](README.fr.md)*

Authentication microservice of **SecureCloud**. It registers users, checks passwords,
issues access and refresh tokens, revokes access instantly and protects against brute force.
The other microservices never see a password: they send the user's token to
`GET /auth/verify` and receive the user identifier and role.

| | |
|---|---|
| Language | C++17 |
| HTTP server | Crow 1.2.1 (HTTPS, multithreaded) |
| Passwords | libsodium, Argon2id |
| Tokens | jwt-cpp, HS256 |
| Database | PostgreSQL 16 through libpqxx |
| Tests | GoogleTest, 99 tests, 100 % line coverage (gcovr) |
| Delivery | Docker (multi-stage, non-root), docker compose, CI pipeline |

## Features

- **Registration and login** with Argon2id password hashes (64 MiB, 2 passes, random salt).
- **Access token**: JWT HS256, valid 1 hour, claims `sub`, `role`, `token_version`, `iss`, `iat`, `exp`.
- **Refresh token**: 32 random bytes (64 hexadecimal characters), valid 7 days. Only its SHA-256
  is stored (`sessions.token_hash`). Each refresh token works once (rotation).
- **Instant revocation**: `users.token_version` is compared with the token on every request.
  Block, logout, password change and revoke increase it, so every older token is refused at once.
- **Brute-force protection**: after 6 failed logins the account is locked for 15 minutes (HTTP 429).
  The counter is stored in the database, so the lock survives a restart. Unknown e-mails get the
  same answer and the same computation time.
- **Two roles**: `User` and `Admin` (`Admin` inherits `User`), 13 permissions.
- **Resilience**: parameterised SQL queries only, automatic reconnection after
  `pqxx::broken_connection`, every route returns JSON 500 instead of crashing, `/health` returns 503
  when the database is down.

## Architecture

```
AuthController  (HTTP, JSON, status codes)
      │
AuthService     (security rules)
      │
PasswordHasher · JwtManager · RefreshTokenGenerator · LoginLimiter · PermissionService
      │
IUserRepository · ISessionRepository  →  PostgresUserRepository · PostgresSessionRepository  →  PostgreSQL
```

`main.cpp` creates the objects, connects them and starts the HTTPS server.
`AuthService` depends only on the repository interfaces, so the tests replace PostgreSQL with
`FakeUserRepository` (in memory).

### UML class diagram

```mermaid
classDiagram
    class AuthController {
        +registerRoutes(app)
    }
    class AuthService {
        +registerUser()
        +login()
        +refresh()
        +verifyToken()
        +logout()
        +changePassword()
        +revokeTokens()
        +blockUser()
        +unblockUser()
        +revokeAccess()
        +isDatabaseAvailable()
    }
    class User {
        -identifier
        -email
        -passwordHash
        -tokenVersion
        -failedLoginAttempts
        -lockedUntilEpochSeconds
        +verifyPassword()
        +changePassword()
    }
    class Admin {
        +blockUser(User)
        +unblockUser(User)
        +revokeAccess(User)
    }
    class IUserRepository {
        <<interface>>
        +findByIdentifier()
        +findByEmail()
        +existsByEmail()
        +create()
        +update()
        +findAll()
        +checkConnection()
    }
    class ISessionRepository {
        <<interface>>
        +create()
        +findByTokenHash()
        +revoke()
        +revokeAllForUser()
    }
    AuthController --> AuthService
    AuthService --> IUserRepository
    AuthService --> ISessionRepository
    AuthService --> JwtManager
    AuthService --> PasswordHasher
    AuthService --> LoginLimiter
    AuthService --> PermissionService
    AuthService --> RefreshTokenGenerator
    IUserRepository <|.. PostgresUserRepository
    ISessionRepository <|.. PostgresSessionRepository
    IUserRepository <|.. FakeUserRepository
    User <|-- Admin
```

### UML sequence diagram: login

```mermaid
sequenceDiagram
    participant C as Client
    participant Ctl as AuthController
    participant S as AuthService
    participant DB as PostgreSQL
    C->>Ctl: POST /auth/login {email, password}
    Ctl->>S: login(email, password)
    S->>DB: findByEmail(email)
    DB-->>S: User (failed_login_attempts, locked_until)
    alt account locked
        S-->>Ctl: TooManyAttempts
        Ctl-->>C: 429 TOO_MANY_ATTEMPTS
    else wrong password (Argon2id verify fails)
        S->>DB: update failed_login_attempts + 1 (6th: locked 15 min)
        Ctl-->>C: 401 INVALID_CREDENTIALS
    else correct password
        S->>DB: reset counter, INSERT session (SHA-256 of refresh token)
        S-->>Ctl: JWT HS256 + refresh token
        Ctl-->>C: 200 {token, refreshToken, role, userIdentifier}
    end
```

### Data model (Merise)

Conceptual model (MCD): **USER** (1,n) — *HAS* — (0,n) **ROLE**; **USER** (0,n) — *OPENS* — (1,1) **SESSION**.

Logical model (MLD): `id` is the primary key, `#` marks a foreign key (both form the key of `user_roles`):

```
users      (id, email, password_hash, first_name, last_name, is_active, token_version,
            failed_login_attempts, locked_until, created_at, updated_at)
roles      (id, name, description, created_at)
user_roles (#user_id, #role_id)
sessions   (id, #user_id, token_hash, created_at, expires_at, revoked_at)
```

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : "given to"
    users ||--o{ sessions : opens
    users {
        bigint id PK
        varchar email UK
        varchar password_hash
        boolean is_active
        integer token_version
        integer failed_login_attempts
        timestamptz locked_until
    }
    roles {
        bigint id PK
        varchar name UK
    }
    user_roles {
        bigint user_id PK, FK
        bigint role_id PK, FK
    }
    sessions {
        bigint id PK
        bigint user_id FK
        varchar token_hash UK
        timestamptz expires_at
        timestamptz revoked_at
    }
```

The tables come from `database/migrations/001_auth.sql` and `database/seeds/001_roles.sql`
(roles `terrain`, `coordinateur`, `admin`). `database/migrations/002_auth_token_version.sql`
adds `token_version`. A `User` is stored with the role `terrain`, an `Admin` with `admin`.

## API

Full reference: [`../docs/api-auth.md`](../docs/api-auth.md).

| Route | Access |
|---|---|
| `POST /auth/register` | public |
| `POST /auth/login` | public |
| `POST /auth/refresh` | refresh token |
| `GET /health` | public |
| `GET /auth/validate`, `GET /auth/verify` | JWT |
| `POST /auth/permissions`, `/auth/logout`, `/auth/change-password`, `/auth/revoke` | JWT |
| `GET /auth/users`, `POST /auth/users/{id}/block`, `/unblock`, `/revoke` | Admin |

Errors are JSON `{"error": "..."}`: 400 `INVALID_INPUT`, 401 `INVALID_CREDENTIALS` / `INVALID_TOKEN`,
403 `FORBIDDEN` / `ACCOUNT_BLOCKED`, 404 `USER_NOT_FOUND`, 409 `EMAIL_ALREADY_USED`,
429 `TOO_MANY_ATTEMPTS`, 500 `INTERNAL_ERROR`, 503 on `/health`.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `AUTH_JWT_SECRET` | yes | | HMAC key, at least 32 characters |
| `PGPASSWORD` | yes | | password of the database user |
| `AUTH_DB_CONNSTR` | no | `host=localhost port=5432 dbname=securecloud user=securecloud_app` | libpqxx connection string |
| `AUTH_PORT` | no | `8443` | HTTPS port |
| `AUTH_TLS_CERTIFICATE` / `AUTH_TLS_PRIVATE_KEY` | no | `certs/server.crt` / `certs/server.key` | TLS files |
| `AUTH_ADMIN_EMAIL` / `AUTH_ADMIN_PASSWORD` | no | `SECURECLOUD_ADMIN_*` | first administrator, created once if absent |

## Build and run (Windows, MSYS2 MinGW64, PowerShell)

```powershell
cd auth-service
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build

$env:PGPASSWORD = "<database password>"
$env:AUTH_JWT_SECRET = "<at least 32 characters>"
$env:AUTH_ADMIN_EMAIL = "admin@securecloud.local"
$env:AUTH_ADMIN_PASSWORD = "<at least 12 characters>"
.\build\auth-service.exe
```

Expected: `PostgreSQL connected` and `listening on https://localhost:8443`.

```powershell
curl.exe -k -s -w "  HTTP %{http_code}\n" https://localhost:8443/health
```

Expected: `{"database":"ok","status":"ok"}  HTTP 200`.

## Tests

The 7 PostgreSQL tests empty their tables, so they need a separate database `securecloud_test`
with the same migrations. Without `AUTH_TEST_DB_CONNSTR` they are skipped.

```powershell
$env:PGPASSWORD = "<database password>"
$env:AUTH_TEST_DB_CONNSTR = "host=localhost dbname=securecloud_test user=securecloud_app"
.\build\auth-tests.exe
```

Expected: `[  PASSED  ] 99 tests.`

Coverage:

```powershell
cmake -S . -B build-coverage -G "MinGW Makefiles" -DAUTH_ENABLE_COVERAGE=ON
cmake --build build-coverage
.\build-coverage\auth-tests.exe
gcovr -r . --filter src/ --exclude src/main.cpp --exclude-lines-by-pattern '^\s*\}\s*$' --gcov-executable "C:\Program Files\msys64\mingw64\bin\gcov.exe" --print-summary build-coverage
```

Expected: `lines: 100.0% (781 out of 781)`.

| Level | Tests | Database |
|---|---|---|
| Classes (User, Admin, hashing, JWT, limiter, permissions) | 43 | none |
| AuthService | 36 | in-memory fake |
| HTTP routes through Crow, no network | 13 | in-memory fake |
| PostgreSQL integration | 7 | `securecloud_test` |

## Docker

From the repository root:

```powershell
$env:POSTGRES_PASSWORD = "<database password>"
$env:AUTH_JWT_SECRET = "<at least 32 characters>"
$env:AUTH_ADMIN_EMAIL = "admin@securecloud.local"
$env:AUTH_ADMIN_PASSWORD = "<at least 12 characters>"
docker compose up --build -d
docker compose ps
```

Expected: both containers `Up (healthy)`. The image is built in two stages, runs as the
non-root user `authservice` and checks `/health` every 10 seconds.

## Project layout

```
auth-service/
├── main.cpp            assembly and HTTPS start
├── src/                26 files: controller, service, components, repositories
├── tests/              10 test files + FakeUserRepository.hpp
├── CMakeLists.txt      build, tests, AUTH_ENABLE_COVERAGE option
├── Dockerfile          multi-stage image
└── .dockerignore
```

## Not implemented yet

Multi-factor authentication (TOTP), mutual TLS between microservices, asymmetric token
signatures (EdDSA), audit log, database connection pool.
