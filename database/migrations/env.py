"""SentinelSOC database migration configuration."""

from alembic import context

from database.alert_models import (
    AlertActivityRecord,
    SecurityAlertRecord,
)
from database.connection import Base, engine
from database.models import SecurityEventRecord

target_metadata = Base.metadata

assert SecurityAlertRecord.__table__.metadata is target_metadata
assert AlertActivityRecord.__table__.metadata is target_metadata

assert SecurityEventRecord.__table__.metadata is target_metadata


def run_migrations_offline():
    context.configure(
        dialect_name="postgresql",
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
