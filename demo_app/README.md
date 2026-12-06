# Local AuthShield login demo

Start both applications from the project root:

```bash
./start.sh
```

Press Ctrl+C to stop both applications. The combined launcher uses ports 5001 and 5002.

**Local demo login** · username `demo`, password `demo1234`. The AuthShield administrator uses their existing credentials.

AuthShield opens at `http://127.0.0.1:5001/login` and uses `instance/team-test.sqlite3`. Sign in with your existing team account. The existing organization has a one-time **Yerel Demo** integration. The demo opens at `http://127.0.0.1:5002/` and reads its demo-only credentials and API key from the private `.env.team-local-demo` file. The launch commands reuse them. They also reuse the signed model configured by `.env.team-model`.

The application stores the API key hash. If you rotate the integration key, replace `AUTHSHIELD_API_KEY` in `.env.team-local-demo` and restart the demo. Keep the file private. For separate launches, use `./start-local.sh authshield` and `./start-local.sh demo`. These commands also support custom ports through `AUTHSHIELD_PORT` and `DEMO_PORT`.

The demo queries temporary IP decisions before checking its credentials. An unexpired block returns HTTP 403. A lookup failure falls back to the demo's local credential checks. Only loopback clients and endpoints are accepted.

Automated tests continue to use independent databases. The earlier end-to-end fixture and its `.env.team-demo` configuration are retained separately.
