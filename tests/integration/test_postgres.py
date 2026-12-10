"""REAL PostgreSQL integration. Missing service is a skip locally and a CI failure."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import make_url
from cpatreaper import schema
from cpatreaper.domain import SafetyError
from cpatreaper.engine import scan
from cpatreaper.store import Store
pytestmark = pytest.mark.integration

@pytest.fixture
def postgres(lab):
    url = os.environ.get('CPATREAPER_TEST_DATABASE_URL')
    if not url:
        if os.environ.get('CPATREAPER_REQUIRE_POSTGRES_TESTS') == '1':
            pytest.fail('CI requires a real PostgreSQL service; URL is missing')
        pytest.skip('Set CPATREAPER_TEST_DATABASE_URL to a disposable PostgreSQL database')
    parsed = make_url(url)
    if not parsed.drivername.startswith('postgresql') or not (parsed.database or '').endswith('_test'):
        pytest.fail('Destructive integration tests require a PostgreSQL database whose name ends in _test')
    store = Store(lab.settings, url)
    schema.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text('DROP TABLE IF EXISTS alembic_version'))
    store.migrate()
    store.import_policy(lab.policy, lab.signatures(lab.policy))
    yield store
    schema.metadata.drop_all(store.engine)
    with store.engine.begin() as connection:
        connection.execute(text('DROP TABLE IF EXISTS alembic_version'))
    store.close()

def test_migration_is_repeatable_and_schema_complete(postgres):
    postgres.migrate()
    assert set(schema.metadata.tables) <= set(inspect(postgres.engine).get_table_names())
    # Match the head defined by the migration scripts, not a stale literal revision.
    config = Config()
    config.set_main_option("script_location", str(Path(schema.__file__).parent / "migrations"))
    current_head = ScriptDirectory.from_config(config).get_current_head()
    assert current_head is not None
    with postgres.engine.connect() as connection:
        assert connection.execute(text('SELECT version_num FROM alembic_version')).scalar_one() == current_head

def test_postgresql_advisory_worker_lock(postgres):
    with postgres.lock('worker'):
        with pytest.raises(SafetyError, match='another_operation'):
            with postgres.lock('worker'):
                raise AssertionError('a second connection must not enter')
    with postgres.lock('worker'):
        pass

def test_concurrent_enqueue_is_exactly_deduplicated(postgres):
    with ThreadPoolExecutor(max_workers=8) as pool:
        identifiers = list(pool.map(lambda _: postgres.enqueue('scan', {'enforce': False}, 'same-event'), range(16)))
    assert len(set(identifiers)) == 1
    assert len(postgres.recent('jobs')) == 1
    postgres.audit_export()

def test_transaction_rollback_and_audit_serialization(postgres):
    count = len(postgres.audit_export())
    with pytest.raises(RuntimeError, match='rollback'):
        with postgres.transaction() as tx:
            postgres.audit(tx, 'must_rollback', {'safe': True})
            raise RuntimeError('rollback')
    assert len(postgres.audit_export()) == count

    def append(index):
        with postgres.transaction() as tx:
            postgres.audit(tx, 'parallel', {'index': index})
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(append, range(24)))
    assert len(postgres.audit_export()) == count + 24

def test_full_enforcement_and_recovery_on_postgres(postgres, lab):
    settings = lab.settings.model_copy(update={'mutations_enabled': True})
    postgres.settings = settings
    result = scan(settings, postgres, lab.provider, enforce=True)
    assert result['status'] == 'complete'
    assert lab.provider.calls == [2002]
    assert postgres.status()['enforcement_healthy'] is True
    identifier = postgres.enqueue('scan', {'enforce': False})
    assert postgres.claim_job()['id'] == identifier
    postgres.recover_jobs()
    assert postgres.claim_job()['id'] == identifier
    with postgres.engine.connect() as connection:
        assert connection.execute(select(schema.actions.c.state)).scalar_one() == 'confirmed_absent'
