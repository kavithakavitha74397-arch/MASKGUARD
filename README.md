# MASKGUARD

**A role-based system that protects sensitive banking data**

MASKGUARD is a demonstration project that controls how different users
access banking-style data. It checks who is signed in, what their role
allows them to see, and whether a SQL query is safe to run. It then
hides or replaces sensitive information when needed.

The project was built for the BFSI-01 Smart Data Masking System for
PII Protection assignment. It uses synthetic demonstration data. It is
not connected to real customer accounts and is not certified for use in
a real bank.

## 1. The problem MASKGUARD addresses

Banks store information such as:
- Customer names and contact details
- Account and card information
- Transaction records
- KYC information
- Loan applications
- Customer support requests
Not every employee needs to see all this information. For example, a
support employee may need to confirm a customer's contact details, while
an analyst may need transaction information for reports.

If every employee can see every field, private information can be
exposed unnecessarily.

MASKGUARD helps reduce this risk. It gives users different
permissions and applies data masking based on their role.

## 2. How MASKGUARD works

In simple terms, the system follows these steps:
1. The user signs in with a username and password.
2. MASKGUARD checks the user's account and role.
3. The user submits a read-only SQL query through the application.
4. The security gateway checks whether the query is allowed.
5. The system checks the user's table and column permissions.
6. Sensitive values are hidden, replaced, or shown according to the
   user's role.
7. The system records an audit entry about the request.
The user receives only the data allowed by the configured rules.

## 3. Main features

| Feature | What it means |
|---|---|
| User login | Checks the user's identity before access is allowed. |
| Role-based access | Gives different users different permissions. |
| SQL safety checks | Checks queries and blocks unsupported or unsafe SQL. |
| Dynamic data masking | Hides or replaces sensitive values based on the user's role. |
| Tokenization | Replaces a sensitive value with a substitute value. |
| Read-only access | Allows data to be viewed without changing database records. |
| Audit logging | Records information about access requests and decisions. |
| Data classification | Identifies columns that may contain personal or sensitive information. |
| System status | Shows application and database readiness information. |

## 4. User roles

MASKGUARD includes four demonstration roles.
| Role | Main purpose | Access summary |
|---|---|---|
| ADMIN | System administration and review | Can access all nine tables. Only selected customer fields are shown without masking; other sensitive fields remain protected. |
| ANALYST | Risk and data analysis | Can access approved business and transaction tables. Personal and financial fields are masked or redacted. |
| SUPPORT_AGENT | Customer support | Can access a limited set of customer and account-related tables. Contact information is shown using configured masking rules. |
| AUDITOR | Audit and review | Can access all nine tables for review, while sensitive personal and financial values remain masked or redacted. |
The exact permissions are controlled by the application's security
policy files. Access is not decided only by what a user selects on the
screen.

### Demo usernames

The project supports these demonstration accounts:
- maskguard_admin
- demo_analyst
- demo_support
- demo_auditor
Passwords are set during account provisioning. Do not publish passwords
in this README, source code, screenshots, or GitHub.

## 5. Data masking explained

Masking changes what a user sees without changing the original stored
value.

Examples:
| Data type | Possible result |
|---|---|
| Mobile number | Only part of the number is visible. |
| Email address | The address is partly hidden. |
| Personal information | Replaced with a protected substitute or hidden. |
| Financial information | Redacted when the role is not allowed to view it. |
The exact result depends on the user's role and the masking rules
configured in the application.

> **Important:** Masking is not the same as deleting data. The purpose is to limit what each user can see.

## 6. System design

MASKGUARD has three main parts:
- Streamlit user interface: The web screen used to sign in, submit
  queries, and view results.
- FastAPI backend: Receives requests, checks users and
  permissions, and returns approved results.
- Security and database layer: Checks SQL, applies access rules
  and masking, and reads the database.

### Request flow

```text
User
 |
 v
Streamlit Web App
 |
 v
FastAPI Backend
 |
 v
Login and Role Check
 |
 v
SQL Safety and Permission Checks
 |
 v
Database Query
 |
 v
Data Masking
 |
 v
Audit Record
 |
 v
Approved Result to User
```

## 7. Technology used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| FastAPI | Backend API |
| Streamlit | Web user interface |
| SQLGlot | SQL parsing and query checks |
| SQLite | Local database and local authentication/audit storage |
| PostgreSQL | Database option used for the hosted deployment |
| Argon2 | Password hashing |
| JWT | Signed login tokens |
| Docker | Runs the application in containers |
| Railway | Hosts the demonstration application |

## 8. Database

The demonstration banking dataset contains nine tables:
1. branches
2. customers
3. kyc_records
4. international_customers
5. accounts
6. cards
7. transactions
8. support_tickets
9. loan_applications
The project supports a local SQLite setup and a PostgreSQL-backed
deployment, according to the configured environment.

The data used for demonstrations is synthetic. It is not real customer
information.

## 9. Security controls

The project includes several controls:
- Passwords are stored as Argon2 password hashes, not as plain text.
- Login tokens are signed using a configured secret.
- SQL requests pass through query validation.
- Only permitted read operations are supported by the query gateway.
- User roles control table and column access.
- Sensitive values are masked or redacted according to policy.
- Database access uses restricted application settings.
- Audit records are designed to avoid storing the actual returned
  banking data.
- Audit records include a hash-chain mechanism to help detect changes.
These controls improve the safety of this demonstration. They do not
guarantee that every possible attack or security weakness has been
eliminated.

## 10. Project structure

The main folders and files are:
```text
MASKGUARD/
├── api/                  # FastAPI backend and user management
├── app/
│   └── ui/               # Streamlit web application
├── security/             # SQL checks, access rules and masking
├── policies/             # Policy-related configuration and examples
├── tests/                # Automated tests
├── docs/                 # Project reports and supporting documents
├── Dockerfile.api        # API container instructions
├── Dockerfile.ui         # UI container instructions
├── docker-compose.yml    # Local multi-container setup
├── .env.example          # Example environment settings
├── ARCHITECTURE.md       # Architecture details
├── SECURITY.md           # Security notes
├── DEPLOYMENT.md         # Deployment instructions
└── README.md             # Project guide
```
Some files may differ as the project changes. Use the actual files in
the repository as the source of truth.

## 11. Run MASKGUARD locally


### Requirements

Install or prepare:
- Python 3.11 or a version supported by the project
- Git
- Docker Desktop, if using Docker
- VS Code or another code editor

### Step 1: Get the project

```bash
git clone https://github.com/kavithakavitha74397-arch/MASKGUARD.git
cd MASKGUARD
```
If you already have the project folder, open that folder in PowerShell
instead.

### Step 2: Create and activate a virtual environment

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
```
If PowerShell blocks activation, use the following command for the
current terminal session:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```


### Step 3: Install dependencies

Use the dependency file included in the repository. For example, if the
project has requirements.txt:
```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```
If the repository uses a different dependency manager or file, follow
that project's instructions.

### Step 4: Configure environment variables

Create a local .env file using .env.example as a guide, if the
application setup requires it.

Set strong, private values for secrets such as the JWT signing secret
and tokenization key. Never commit .env to GitHub.

### Step 5: Start the application

The simplest local option is Docker Compose:
```bash
docker compose up -d --build
```
Then open the Streamlit interface:
```text
http://localhost:8501
```
To view container status:
```bash
docker compose ps
```
To view logs:
```bash
docker compose logs -f
```
To stop the containers:
```bash
docker compose down
```
Do not add -v to the stop command unless you intentionally want to
remove the Docker volumes and their stored data.

For non-Docker development, follow the API and UI startup commands
documented in DEPLOYMENT.md and the project configuration.

## 12. Hosted demonstration

The project has been deployed as separate services on Railway:
- User interface: https://maskguard-ui-production.up.railway.app
- API: https://maskguard-api-production.up.railway.app
The UI communicates with the API using the configured
MASKGUARD_API_URL.

The API's /health endpoint checks whether the API process is
responding. It does not, by itself, prove that the database is
ready. Use the application's readiness check for database and
configuration checks.

Hosted services need correctly configured environment variables and
persistent storage for authentication and audit data. Never put
passwords, database credentials, JWT secrets, or tokenization keys in
this README.

## 13. Production account setup

The hosted environment uses its own authentication database. Local
demonstration accounts are not automatically copied into the hosted
environment.

The first administrator is provisioned using the project's supported
user-management command from the API service environment:
```bash
python -m api.user_store provision-first-admin
```
After the first administrator exists, the supported demonstration
accounts can be provisioned with:
```bash
python -m api.user_store provision-account demo_analyst ANALYST
python -m api.user_store provision-account demo_support SUPPORT_AGENT
python -m api.user_store provision-account demo_auditor AUDITOR
```
The command asks for the existing administrator's login details and the
new account's password. Passwords are entered privately through the
prompt. Use strong, different passwords. Do not paste passwords into a
terminal command or share them with other people.

Run these commands only in the intended hosted API environment and only
if the accounts do not already exist.

## 14. API endpoints

The backend provides endpoints for login, user information, query
requests, audit information, and system status.
| Endpoint | Purpose |
|---|---|
| GET /health | Checks whether the API process is responding. |
| POST /auth/token | Signs in and requests an access token. |
| GET /users/me | Returns information about the signed-in user. |
| GET /schema | Returns database schema information. |
| GET /status | Returns application status information. |
| GET /scanner | Returns scanner information. |
| GET /readiness | Checks readiness; requires administrator access. |
| POST /query | Submits a query through the security gateway. |
| GET /audit | Reads audit information; requires administrator access. |
Use the API's interactive documentation, if enabled in the current
environment, to inspect request and response formats.

## 15. Testing

The project includes automated tests for important parts of the
application, including authentication, SQL validation, access rules,
masking, and audit behavior.

Run the test suite from the project root:
```bash
pytest -q
```
A live PostgreSQL integration test may be skipped unless a separate
protected test database is configured. Do not point integration tests at
a database containing data that must be preserved.

Always run the tests against the current code before reporting a test
count. A previous project verification reported 264 passed and 1
skipped; this is a historical result, not a guarantee that the current
checkout has the same result.

## 16. Known limitations

MASKGUARD is a demonstration project. It has important limitations:
1. No row-level authorization: The current policy controls access
   at the table and column level. It does not restrict a user to only
   specific customer rows.
2. Not certified for banking production: The project has not been
   independently certified or approved for handling real banking data.
3. Audit-chain limits: Hash chaining can help reveal changes, but
   it cannot prevent a person with full control of the audit storage
   from rewriting the entire store.
4. Operational controls are limited: Features such as account
   lockout, advanced session management, and full production monitoring
   may need further work.
5. Synthetic data only: The demonstration dataset must not be
   treated as real customer data.
Do not use this project to protect real banking data without a separate
security review, threat assessment, testing, and approval process.

## 17. Future improvements

Possible future work includes:
- Add row-level access rules.
- Add account lockout and stronger login protection.
- Improve session and token lifecycle management.
- Store audit records in a separate, protected system.
- Add security monitoring and alerting.
- Add more automated security and integration tests.
- Conduct an independent security review.

## 18. Related documentation

See these files in the repository for more detail:
- ARCHITECTURE.md --- how the application is structured.
- SECURITY.md --- security controls and known risks.
- DEPLOYMENT.md --- local and hosted deployment guidance.
- docs/ --- supporting reports and project evidence.

## Project summary

MASKGUARD controls who can view banking data and what information they
can see. It checks user roles, validates SQL queries, applies data
masking, and records audit information. It demonstrates how access to
sensitive data can be limited in a banking-style system.

Project: BFSI-01 Smart Data Masking System for PII Protection
Name: MASKGUARD
Purpose: Educational and demonstration use with synthetic data
