# TrustFlow Database Migrations (Alembic)

TrustFlow uses **Alembic** for managing database schema migrations. This ensures version control of the database schema and enables seamless upgrades and rollbacks across environments.

## 1. Prerequisites

Before running migrations, ensure:
1. The virtual environment is active.
2. The `DATABASE_URL` environment variable is configured to point to your PostgreSQL instance.

Example:
```bash
export DATABASE_URL="postgresql://postgres:523421d0e304d0d21182e45b66e4c0ee@127.0.0.1:5432/trustflow"
```

---

## 2. Common Migration Commands

### A. Run Pending Migrations (Upgrade)
To apply all pending migrations and bring the database schema to the latest version (`head`):
```bash
alembic upgrade head
```

### B. Revert Last Migration (Downgrade)
To rollback the database schema by exactly one migration step:
```bash
alembic downgrade -1
```

To rollback to a specific revision:
```bash
alembic downgrade <revision_id>
```

### C. Create a New Migration (Autogenerate)
After editing SQLAlchemy models in `src/database.py`, autogenerate a migration script comparing the current state of the database with the updated model classes:
```bash
alembic revision --autogenerate -m "Add new field to users"
```
*Note: Always review the generated script in `alembic/versions/` before applying it to production.*

### D. View Migration History & Status
To view the list of all migrations and their order:
```bash
alembic history --verbose
```

To view the currently applied database revision ID:
```bash
alembic current
```

---

## 3. Configuration & Schema Integrity

* **Dynamic DB Resolution**: The `DATABASE_URL` is fetched dynamically in `alembic/env.py`. Do not hardcode database credentials in `alembic.ini`.
* **Metadata Registration**: All SQLAlchemy models are imported and registered against the shared declarative `Base.metadata` inside `src/database.py`. Autogenerate will capture modifications to models automatically.
