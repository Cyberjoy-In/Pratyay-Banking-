# PRATYAY

**Banking System Prototype**

PRATYAY is a security-focused banking workflow prototype for customer accounts, internal transfers, lending, fixed deposits, card operations, identity intelligence, administrator review, and transaction audit delivery.

- **Development period:** 22 July 2026 to 22 November 2026
- **Developer / repository owner:** Cyberjoy-In
- **Repository compatibility:** the existing package name, API paths, database names, and environment-variable names remain `securepay` so the application configuration is not broken by the visual rebrand.

## What is implemented

### Customer banking

- Customer registration with bcrypt password hashing.
- Login with seven-day JWT sessions, account-status checks, rate limiting, and token-version invalidation after password changes.
- Automatic account creation during registration with a server-generated account number and opening balance.
- Authenticated balance and transaction synchronisation through `/api/sync`.
- Internal account-to-account transfers with validation, idempotency keys, receiver approval, and MongoDB transaction settlement.
- Sender/receiver token exchange for the step-up transfer workflow, with camera-consent and audit-capture steps in the UI.
- Customer password change, logout, and account activity display.

### Loans

- Customer loan applications with amount, purpose, employment, income, and tenure details.
- Illustrative 12% annual EMI calculation and an `UNDER_REVIEW` workflow.
- Reviewer/admin approval or rejection, followed by protected disbursement.
- Repayments split into interest and principal, with `ACTIVE` and `CLOSED` states.
- Idempotency and audit events for application, decision, disbursement, and repayment actions.

### Fixed deposits

- Authenticated opening and listing through `/api/fds`.
- 12-, 24-, and 36-month products with illustrative 7.10% simple annual interest and a ₹5,000 minimum.
- Balance debit, maturity-date calculation, premature closure, settlement, and ledger entries in MongoDB transactions.
- Protected maturity processing for an administrator/reviewer or a separately configured worker token.

### Cards

- Card application, reviewer/admin approval and activation, customer block/unblock, and daily-limit updates.
- Masked card records only; full card numbers, CVVs, and real card credentials are not created.
- Server-side daily spending checks and simulated payments through `/api/cards`.

### Administrator workspace

- Role-protected administrator/reviewer access through `/api/admin`.
- Paginated dashboard views for customers, transactions, loans, fixed deposits, cards, and audit events.
- Identity lookup, loan decisions, card decisions, account suspension/reactivation, and authorized audit retry.
- `npm run bootstrap-admin` promotes an already registered account identified by `ADMIN_EMAIL`; it does not create an account or change the password.

### Identity Intelligence

- Administrator/reviewer-only lookup of an existing customer selected from MongoDB.
- Google enrichment through the separately running OSINT PLATFORM service when configured.
- Mobile lookup through the configured read-only SQLite identity database.
- Google and mobile lookups run independently. Raw enrichment results are returned to the authorized workspace and are not persisted as MongoDB customer data.
- Each lookup creates an `IDENTITY_LOOKUP` audit event. Identity lookup events are excluded from Telegram delivery by the audit outbox.

### Audit and Telegram delivery

- Financial operations commit an audit event with the database operation.
- The browser can then attach explicit camera consent, an optional JPEG snapshot, user-agent/IP telemetry, and location data through `/api/audit`.
- Ready audit events are sent through the server-side Telegram Bot API integration when configured.
- The MongoDB outbox uses bounded retries and delivery states (`PENDING`, `PROCESSING`, `DELIVERED`, and `FAILED`). Delivered photo data is cleared from the outbox.

## Actual architecture

```text
Customer/admin browser (index.html)
              |
              v
Node.js HTTP server + shared API router
  local: server.js       hosted: api/[...path].js on Vercel
              |
              v
MongoDB primary store
  users, accounts, transactions, ledgers, loans, FDs, cards, audit events

Identity Intelligence uses separate read-only sources:
  OSINT PLATFORM HTTP API       SQLite identity database

Audit delivery:
  MongoDB audit outbox -> Telegram Bot API
```

MongoDB is the source of truth for application customers, accounts, financial records, authorization, and audit events. The OSINT service and the local SQLite identity source are external/read-only enrichment sources; they are not MongoDB replicas and their raw results are not saved to MongoDB.

## Technologies used

| Area | Technology actually used |
| --- | --- |
| Frontend | Single-page HTML, CSS, vanilla JavaScript, inline SVG, browser `fetch`, `localStorage`, `MediaDevices`, and Canvas JPEG capture |
| Local backend | Node.js core HTTP server and a custom API router |
| Hosted backend | Vercel catch-all function at `api/[...path].js` using the same shared router |
| Database | MongoDB through the official `mongodb` driver |
| Local identity source | Node `node:sqlite`, opened read-only |
| Authentication | `bcrypt` password hashes and `jsonwebtoken` JWTs |
| Audit delivery | Telegram Bot API through server-side credentials and a MongoDB outbox |
| Market lookup | Finnhub API through a server-side API key |
| IP context | Client-side lookup through `ipapi.co` when enabled by the workflow |
| Testing | Node built-in `node:test` security test suite and Node syntax checks |

There is no React, Express, Tailwind, frontend bundler, or ORM in the current implementation.

## Endpoints and data flow

The browser uses same-origin relative API paths by default. The main routes are:

| Route | Purpose |
| --- | --- |
| `/api/register` | Register a customer and create an account |
| `/api/login` | Authenticate a customer, reviewer, or administrator |
| `/api/sync` | Return the signed-in customer's balance and recent transactions |
| `/api/change-password` | Change the password and increment the token version |
| `/api/transfer` | Validate and initiate an internal transfer |
| `/api/approve` | Receiver-side approval and final transfer settlement |
| `/api/portfolio` | Customer portfolio, loan applications, and repayments |
| `/api/fds` | Fixed-deposit open, close, list, and maturity operations |
| `/api/cards` | Card lifecycle, limits, and simulated payment operations |
| `/api/admin` | Protected administration, identity, and audit operations |
| `/api/audit` | Attach consented telemetry/photo data and trigger audit delivery |
| `/api/grievance` | Store authenticated customer support grievances |
| `/api/service_request` | Store authenticated service requests |
| `/api/bbps` | Server-side simulated bill-payment workflow |
| `/api/invest` | Server-side market quote lookup through Finnhub |

## Banking workflows

### Registration and login

1. The customer submits validated registration data to `/api/register`.
2. The server hashes the password, creates a `customer` user, and creates the linked account in a MongoDB transaction.
3. Login verifies the bcrypt hash and account status, then returns a signed JWT.
4. Protected requests verify the JWT, current database user status, role where required, and token version.

### Internal transfer

1. The customer enters a receiver account and amount. The server validates ownership, account status, amount precision, receiver existence, and idempotency.
2. The server creates a pending transaction and a `TRANSFER_INITIATED` audit event. Funds are not debited at initiation.
3. For an untrusted transfer, the UI displays a sender/receiver token exchange. A previous completed relationship may mark the transfer as trusted in the UI, but final approval remains server-controlled.
4. The receiver gives consent and approves the transaction through `/api/approve`.
5. A MongoDB transaction verifies the pending state and receiver, checks the sender balance, debits the sender, credits the receiver, and marks the transfer completed.
6. The browser submits the consented audit telemetry/photo through `/api/audit`; the outbox then attempts Telegram delivery.

The current prototype does not reserve funds when a transfer is first initiated. A final approval can fail if the sender balance is no longer sufficient.

### Loan lifecycle

```text
UNDER_REVIEW -> APPROVED -> DISBURSED -> ACTIVE -> CLOSED
       \-> REJECTED
```

The customer applies, an authorized reviewer/admin decides, and a protected disbursement credits the account. Repayments debit the account, record principal and interest separately, update the outstanding balance, and close the loan when fully paid.

### Fixed-deposit lifecycle

1. The customer opens an FD after confirmation and a balance check.
2. The server debits the account and creates the FD, ledger entry, and audit event in one MongoDB transaction.
3. The deposit remains active until a maturity worker/admin action processes it, or the customer closes it early.
4. Maturity or premature closure credits the settlement amount once and records the financial and audit entries.

FD maturity processing is an explicit API/worker operation; the current local server does not include an automatic scheduler.

### Card lifecycle

1. A customer submits an application.
2. A reviewer/admin approves and activates it.
3. The customer can block/unblock an active card and update the daily limit.
4. `SIMULATE_PAYMENT` atomically checks the active state and daily limit, records a simulated card transaction, and creates an audit event.

### Identity lookup lifecycle

1. An authorized administrator/reviewer selects a customer from the MongoDB-backed list.
2. The selected email can be sent to the configured OSINT PLATFORM service for Google enrichment.
3. The selected mobile can be matched against the read-only SQLite source.
4. Results are displayed only to the authorized workspace, and the lookup outcome is recorded as an audit event without persisting raw enrichment data.

## Simulated, partial, or frontend-only functions

These functions should not be presented as production banking integrations:

- IMPS, NEFT, RTGS, and payment-method labels are UI choices; the current settlement path is internal account-to-account only.
- Card payments are explicitly simulated and do not connect to a card network or merchant acquirer.
- BBPS providers use simulated providers and the current UI does not expose a complete live biller integration.
- The camera step records consent and an optional image; it is not biometric identity verification.
- Beneficiary rows are currently maintained in the browser UI and are not a persistent backend beneficiary service.
- Statement download is generated locally from the currently displayed transaction table, not from a separate statement API.
- Investment quotes are a server-side Finnhub lookup and are not persisted or used for trading.
- Grievances and service requests are stored, but no complete Telegram/support-team workflow is connected to them.
- FD maturity requires an explicit administrator/worker operation; no built-in scheduler runs it automatically.
- The OSINT PLATFORM and Windows/local SQLite source are local or separately hosted dependencies. A Vercel deployment cannot reach `127.0.0.1` or a Windows file path unless those services are separately hosted and securely exposed.

## Local setup

### Prerequisites

- Node.js release with `node:sqlite` support.
- MongoDB Atlas or another MongoDB deployment that supports the transactions used by the application. A standalone MongoDB process may not support all settlement workflows.
- Optional: a separately running OSINT PLATFORM service and an approved read-only SQLite identity database.

### Install and run

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

For a production-style start command, use:

```bash
npm start
```

To promote an already registered account to administrator:

```bash
npm run bootstrap-admin
```

Set `ADMIN_EMAIL` before running the bootstrap command. The script preserves the existing password hash and does not create a new account.

### Environment configuration

Copy `.env.example` to a local `.env` and replace every placeholder with a value appropriate for the environment. `.env` is intentionally ignored by Git and must never be committed.

| Variable | Use |
| --- | --- |
| `MONGODB_URI` | MongoDB connection string |
| `MONGODB_DB_NAME` | Application database name |
| `JWT_SECRET` | Long random JWT signing secret |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Server-side audit delivery configuration |
| `FINNHUB_API_KEY` | Optional server-side market lookup key |
| `FD_MATURITY_WORKER_TOKEN` | Optional protected FD maturity worker credential |
| `ADMIN_EMAIL` | Existing account to promote with the bootstrap script |
| `TRUST_PROXY`, `TRUSTED_PROXY_HOPS` | Trusted reverse-proxy request settings |
| `IDENTITY_DB_PATH` | Approved read-only SQLite identity database path |
| `IDENTITY_PROVIDER` | Identity provider mode, such as `osint` |
| `OSINT_LOOKUP_URL` | Separately running OSINT PLATFORM lookup URL |
| `JWT_ISSUER`, `JWT_AUDIENCE` | Optional JWT validation context |

Do not put real credentials, local private file paths, OSINT records, or investigation data in the repository, screenshots, logs, or public deployment configuration.

## Vercel deployment

The repository includes the existing single catch-all entry point `api/[...path].js`. It dispatches the same shared API router used by `server.js`; no banking API contract is changed by the rebrand.

For an existing Vercel project, configure the required environment variables in Vercel's protected settings and deploy from the repository's normal integration. Do not assume that a local `.env`, Windows SQLite path, `127.0.0.1` OSINT URL, or local MongoDB address is available to Vercel. OSINT and identity services must be separately reachable, authenticated, and governed if they are required in a hosted environment.

## Security and privacy notes

- Database, JWT, Telegram, and market-provider credentials are read server-side; they are not embedded in `index.html`.
- Passwords are stored as bcrypt hashes, not plaintext.
- Role checks and current account status are enforced in protected backend routes.
- Financial actions use idempotency keys and MongoDB transactions where implemented.
- Audit delivery is best-effort with bounded retry; a browser closing before `/api/audit` can leave a committed event waiting for authorized review.
- JWTs are stored in browser `localStorage` by the current frontend. Production deployments should review this choice and add an appropriate threat model and browser security policy.
- Financial amounts use integer paise-style values in the ledger paths, while some account balance paths still use numeric MongoDB values. This prototype needs a monetary-type standardization before regulated production use.
- Camera, IP, OSINT, and transaction data require explicit consent, access control, retention rules, and legal/privacy review.

## Verification

Run the repository test suite with:

```bash
npm test
```

The current test command runs the Node security tests in `test/security.test.js`. Syntax checks should also be run for backend JavaScript and the inline browser script before deployment.

PRATYAY is an educational and operational workflow prototype. It is not a licensed bank, payment processor, card issuer, identity provider, or regulated lending platform.
