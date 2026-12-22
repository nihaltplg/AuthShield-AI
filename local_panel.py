"""Local dashboard with its own SQLite database and random session key."""
import secrets
import webbrowser
from werkzeug.serving import make_server
from app import create_app

if __name__ == "__main__":
    app = create_app({"SECRET_KEY": secrets.token_hex(32),
                      "SESSION_COOKIE_NAME": "authshield_github_local",
                      "SQLALCHEMY_DATABASE_URI": "sqlite:///authshield.db"})
    server = make_server("127.0.0.1", 5058, app, threaded=True)
    url = "http://127.0.0.1:5058/login"
    print(url, flush=True)
    webbrowser.open(url)
    server.serve_forever()
