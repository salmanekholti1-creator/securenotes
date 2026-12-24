"""Point d'entrée Gunicorn."""

from . import create_app

app = create_app()
