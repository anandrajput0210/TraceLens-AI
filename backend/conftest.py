import os

from app.db import configure_database
from app.db import Base
from app.models import db_models

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["TRACELENS_TEST_AUTH_BYPASS"] = "true"
engine = configure_database("sqlite://")
Base.metadata.create_all(engine)
