"""Run the demo only on the loopback interface."""
import os

from demo_app.server import create_app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("DEMO_PORT", "5002")), debug=False)
