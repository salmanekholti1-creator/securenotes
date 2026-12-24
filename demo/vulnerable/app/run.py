"""FAILLE (CWE-489) : serveur de développement en mode debug, exposé sur toutes les interfaces."""

from app import create_app

if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=8000, debug=True)
