# Babbel API Test Suite

Comprehensive Jest-based integration test suite for the Babbel API, providing full coverage of all endpoints and functionality.

## Quick Start

```bash
# Install dependencies
npm install

# Run all API tests with Docker setup (the containers keep running)
npm test

# Run tests without Docker setup (containers already running)
npm run test:quick

# Run specific test suite
npm run test:stations
npm run test:tts

# Run offline unit tests for test helpers/validators
npm run test:unit

# Run with Jest options
npm run test:quick -- --verbose
```

## Usage

```bash
# Full test suite with Docker orchestration
npm test

# Individual suites (same Docker setup as npm test)
npm run test:auth          # Authentication tests
npm run test:permissions   # Permission/RBAC tests
npm run test:stations      # Station CRUD tests
npm run test:voices        # Voice management tests
npm run test:station-voices # Station-voice relationship tests
npm run test:stories       # Story tests with file uploads
npm run test:tts           # Text-to-speech endpoint tests
npm run test:settings      # TTS settings singleton tests
npm run test:bulletins     # Bulletin generation tests
npm run test:cleanup       # Bulletin file cleanup tests
npm run test:automation    # Public automation endpoint tests
npm run test:users         # User management tests
npm run test:validation    # Input validation and security tests

# Skip Docker setup (alias for test:quick)
npm run test:no-docker
```

## Test Structure

```
tests/
├── jest.config.js            # Jest configuration (sequential, 60s timeout)
├── jest.unit.config.js       # Offline Jest configuration for tests/lib
├── jest.testSequencer.js     # Enforces test execution order
├── jest.globalSetup.js       # Docker orchestration (start containers)
├── jest.globalTeardown.js    # Cleanup (cookies, optional Docker stop)
├── jest.setupAfterEnv.js     # Per-file setup (auth, globals, custom matchers)
├── fixtures/                 # Test data fixtures
│   ├── dev-admin.sql         # admin/admin login, added by docker-compose.yml and make db-reset
│   └── README.md             # Fixture documentation
├── lib/
│   ├── ApiHelper.js          # HTTP client with shared cookie-jar sessions
│   ├── ResourceManager.js    # FK-ordered resource tracking and cleanup
│   ├── TestHelpers.js        # Test data creation utilities
│   ├── generators/           # Declarative test generators
│   │   ├── CrudTestGenerator.js       # CRUD operation tests
│   │   ├── QueryTestGenerator.js      # Query parameter tests
│   │   ├── ValidationTestGenerator.js # Field validation tests
│   │   └── index.js
│   └── schemas/              # Resource definitions for generators
│       ├── stations.schema.js
│       ├── voices.schema.js
│       ├── users.schema.js
│       ├── stories.schema.js
│       ├── station-voices.schema.js
│       └── bulletins.schema.js
├── auth/
│   ├── auth.test.js          # Authentication tests
│   ├── permissions.test.js   # Permission/RBAC tests
│   └── lockout.test.js       # Account lockout tests
├── stations/
│   └── stations.test.js      # Station CRUD and query tests
├── voices/
│   └── voices.test.js        # Voice management tests
├── station-voices/
│   └── station-voices.test.js # Station-voice relationship tests
├── stories/
│   └── stories.test.js       # Story tests with file uploads
├── tts/
│   └── tts.test.js           # Text-to-speech endpoint tests
├── settings/
│   └── tts-settings.test.js  # TTS settings and pronunciation rules tests
├── bulletins/
│   ├── bulletins.test.js     # Bulletin generation tests
│   └── bulletin-cleanup.test.js # Purged bulletin behavior tests
├── automation/
│   └── automation.test.js    # Public automation endpoint tests
├── users/
│   └── users.test.js         # User management tests
├── openapi/
│   └── openapi-contract.test.js # OpenAPI contract tests
└── validation/
    └── validation.test.js    # Input validation and security tests
```

## Test Execution Order

Every suite can run on its own. Within a job, the suites share one database and run one at a time, in the order of [jest.testSequencer.js](jest.testSequencer.js). CI runs two jobs in parallel, each with its own MySQL and API.

The unit tests in `tests/lib/` run separately and offline, with `npm run test:unit`.

## Test Generators

Three generators produce standardized tests from declarative schema configurations:

| Generator | Purpose | Tests Generated |
|-----------|---------|-----------------|
| `CrudTestGenerator` | Create, Read, Update, Delete operations | ~14 per resource |
| `QueryTestGenerator` | Search, sort, filter, pagination, field selection | ~25 per resource |
| `ValidationTestGenerator` | Required fields, type validation, boundaries, unique constraints | ~15 per resource |

Resources with full generator coverage: stations, voices, users, station-voices. Stories and bulletins use partial generator coverage plus manual business logic tests.

## Test Coverage

| Suite | Type |
|-------|------|
| auth | Manual, domain-specific |
| permissions | Manual RBAC coverage |
| lockout | Manual login-lockout coverage |
| stations | Generated CRUD, query, and validation plus business rules |
| voices | Generated CRUD, query, and validation plus business rules |
| station-voices | Generated CRUD, query, and validation plus duplicate pairs and the removed update route |
| stories | Generated query coverage plus manual scheduling, audio, metadata, and status behavior |
| tts | Manual TTS validation chain |
| settings | Manual TTS settings singleton, pronunciation rules, validation, and RBAC coverage |
| bulletins | Generated query coverage plus manual generation, caching, history, and story selection behavior |
| bulletin-cleanup | Manual purge behavior |
| automation | Manual public endpoint behavior |
| users | Generated CRUD, query, and validation plus user lifecycle behavior |
| openapi-contract | Manual OpenAPI request/response contract coverage |
| validation | Manual security and validation coverage |
| tests/lib | Offline unit coverage for test helpers and validators |

### Coverage Areas

- Authentication and session management
- Role-based access control (admin, editor, viewer)
- CRUD operations for all resources
- Modern query parameters (search, sort, filter, pagination, field selection)
- File uploads (stories) and audio processing
- Text-to-speech generation via ElevenLabs
- TTS settings and pronunciation-rule management
- Bulletin generation and caching
- Bulletin file cleanup and purge behavior
- Public automation endpoint
- Input validation and boundary testing
- SQL injection, XSS, and path traversal prevention
- RFC 9457 error response format compliance

## Environment Variables

```bash
# API Configuration
API_BASE=http://localhost:8080    # API base URL

# MySQL Configuration (matching docker-compose defaults)
MYSQL_USER=babbel
MYSQL_PASSWORD=babbel
MYSQL_DATABASE=babbel

# Docker Control
JEST_SKIP_DOCKER=true            # Skip Docker setup
JEST_STOP_DOCKER=true            # Stop containers after tests

# TTS Testing
BABBEL_TEST_TTS_ENABLED=true             # Enable TTS validation chain tests
BABBEL_TEST_TTS_REAL_API=true            # Enable real ElevenLabs API tests
BABBEL_TEST_ELEVENLABS_VOICE_ID=your-voice-id
```

## Contributing

When adding new tests:

1. Create a `.test.js` file following the AAA pattern (Arrange, Act, Assert)
2. Use `when...then` test naming convention
3. Use `global.api`, `global.helpers`, and `global.resources` for shared functionality
4. Track created resources with `global.resources.track()` for automatic cleanup
5. For new resources, create a schema in `tests/lib/schemas/` and use generators
6. Add the test file to `jest.testSequencer.js` in the correct position
7. Add an npm script in `package.json`

## License

MIT - See main repository LICENSE file
