# Bot detection example

Runs Caddy with the AppSec handler in front of a CrowdSec v1.8 AppSec component with [bot detection](https://docs.crowdsec.net/docs/next/appsec/bot_detection/intro/) enabled.
Caddy is built from the checked out source.

## Usage

```bash
docker compose up -d --build
```

Wait until CrowdSec is ready (`docker compose logs -f crowdsec`, look for `Appsec Runner ready to process event`), then:

- open http://localhost:8080 in a fresh browser session and confirm that the challenge completes and the upstream response appears
- `curl -i http://localhost:8080` returns the challenge page
- `curl -i http://localhost:8080/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php` is blocked by virtual patching with a 403
- `docker compose exec crowdsec cscli metrics show bot-detection` shows the challenge funnel

To run the relay test from the repository root with a container runtime available, use `go test -race -tags=e2e -timeout=25m -run '^TestAppSecChallengeRelay$' ./test/e2e`. It checks the page, assets, a failed submission and a cookie granted by CrowdSec. The browser check above also exercises the JavaScript and proof of work.

The API key is fixed for the example only; generate one with `cscli bouncers add` for any real deployment.
