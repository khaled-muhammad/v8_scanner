# V8 Scanner Utils Package

This package contains utility functions and classes used throughout the V8 Scanner application. The utilities have been modularized for better organization, maintainability, and code reuse.

## Package Structure

The `utils` package has been modularized into the following components:

| Module | Description |
|--------|-------------|
| `logging_utils.py` | Functions for logging and error handling |
| `database_utils.py` | Database initialization and operations |
| `config_utils.py` | Configuration loading and management |
| `http_utils.py` | HTTP-related operations (headers, requests) |
| `security_utils.py` | Security features (rule engine, vulnerability checks) |
| `url_utils.py` | URL normalization and manipulation |
| `integration_utils.py` | External integrations (JIRA, Slack, Teams, SIEM) |
| `string_utils.py` | String manipulation and randomization |
| `utils.py` | Legacy module (maintained for backward compatibility) |

## Importing

All utility functions and classes can be imported directly from the `utils` package:

```python
from src.utils import log_critical_error, init_db, normalize_url
```

## Module Contents

### logging_utils.py
- `log_critical_error`: Log critical errors and send notifications
- `setup_logging`: Configure logging handlers and uncaught exception handler

### database_utils.py
- `init_db`: Initialize SQLite database with indexes

### config_utils.py
- `load_config`: Load configuration with fallback to default config

### http_utils.py
- `USER_AGENTS`: List of browser-like user agents
- `get_random_headers`: Generate random HTTP headers
- `get_headers`: Build deterministic HTTP headers
- `get_random_proxy`: Get random proxy configuration
- `get_authenticated_client`: Create authenticated HTTP client
- `rate_limited_request`: Perform rate-limited HTTP requests

### security_utils.py
- `RuleEngine`: YARA-based vulnerability detection
- `is_private_host`: Check if URL/host is a private address

### url_utils.py
- `ensure_url_protocol`: Add HTTP protocol if missing
- `normalize_url`: Normalize URL (lowercase, remove default ports, etc.)

### integration_utils.py
- `send_to_siem`: Send vulnerability to SIEM
- `create_jira_ticket`: Create JIRA ticket for vulnerability
- `send_slack_alert`: Send Slack notification
- `send_teams_alert`: Send Teams notification
- `send_email_alert`: Send email notification

### string_utils.py
- `random_string`: Generate random string
- `mutate_value`: Create mutated value for fuzzing
- `simple_mutate`: Generate multiple mutations of a payload

## Testing

Run `test_imports.py` to verify all functions are correctly imported:

```bash
python -m src.utils.test_imports
```

