"""Import all ORM models so SQLAlchemy metadata is populated before create_all."""
from app.models.target import Target  # noqa: F401
from app.models.scan import Scan  # noqa: F401
from app.models.finding import Finding, Evidence, AuditLog  # noqa: F401
from app.models.schedule import ScanSchedule  # noqa: F401
