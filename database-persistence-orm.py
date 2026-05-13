# blueprintshield/persistence/models.py
# SQLAlchemy ORM models for PostgreSQL persistence layer

from sqlalchemy import create_engine, Column, String, Integer, Float, DateTime, ForeignKey, JSON, Index, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import uuid
from contextlib import contextmanager
import logging

logger = logging.getLogger(__name__)

Base = declarative_base()

# ============================================
# DATABASE MODELS
# ============================================

class Tenant(Base):
    """Multi-tenant isolation"""
    __tablename__ = 'tenants'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(255), nullable=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    findings = relationship("Finding", back_populates="tenant", cascade="all, delete-orphan")
    evidence = relationship("Evidence", back_populates="tenant", cascade="all, delete-orphan")
    remediations = relationship("Remediation", back_populates="tenant", cascade="all, delete-orphan")

class Finding(Base):
    """Infrastructure drift findings"""
    __tablename__ = 'findings'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey('tenants.id'), nullable=False, index=True)
    resource_id = Column(String(255), nullable=False, index=True)
    resource_type = Column(String(100), nullable=False)  # aws_s3_bucket, aws_rds_cluster, etc.
    drift_type = Column(String(100), nullable=False, index=True)  # encryption_disabled, public_access, etc.
    severity = Column(String(20), nullable=False, index=True)  # CRITICAL, HIGH, MEDIUM, LOW
    status = Column(String(50), nullable=False, index=True, default='open')  # open, acknowledged, in_progress, fixed, verified
    
    # Finding details
    expected_value = Column(String(1000), nullable=True)
    actual_value = Column(String(1000), nullable=True)
    confidence = Column(Float, nullable=False, default=0.8)  # 0.0-1.0
    
    # Rule tracking (for learning loop)
    rule_id = Column(String(255), nullable=True, index=True)
    rule_version = Column(String(50), nullable=True)
    false_positive = Column(Boolean, nullable=False, default=False)
    
    # Control mappings
    control_ids = Column(JSON, nullable=True)  # ["CIS_2.1.5", "SOC2_CC6.1"]
    
    # SLA tracking
    sla_type = Column(String(50), nullable=True)  # critical, high, medium, low
    sla_due_at = Column(DateTime, nullable=True, index=True)
    
    # Timestamps
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    tenant = relationship("Tenant", back_populates="findings")
    evidence = relationship("Evidence", back_populates="finding", cascade="all, delete-orphan")
    remediation = relationship("Remediation", back_populates="finding", uselist=False, cascade="all, delete-orphan")
    
    # Indexes for performance
    __table_args__ = (
        Index('idx_findings_tenant_status', 'tenant_id', 'status'),
        Index('idx_findings_tenant_severity', 'tenant_id', 'severity'),
        Index('idx_findings_created', 'created_at'),
    )

class Evidence(Base):
    """Immutable evidence chain for findings"""
    __tablename__ = 'evidence'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey('tenants.id'), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey('findings.id'), nullable=False, index=True)
    
    # Evidence source
    evidence_type = Column(String(50), nullable=False)  # cloudtrail, config, vpc_flow, app_log
    source_uri = Column(String(1000), nullable=True)  # S3 URI, CloudTrail event ID, etc.
    source_timestamp = Column(DateTime, nullable=True)
    
    # Cryptographic chain of custody
    sha256_hash = Column(String(64), nullable=False, index=True)  # SHA256 of evidence
    signature = Column(String(2000), nullable=True)  # Base64-encoded KMS signature
    kms_key_version = Column(String(255), nullable=True)
    
    # Chain of custody metadata
    chain_of_custody = Column(JSON, nullable=True)  # {source, timestamp, hash}
    
    # Timestamps (immutable)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    
    # Relationships
    tenant = relationship("Tenant", back_populates="evidence")
    finding = relationship("Finding", back_populates="evidence")

class Remediation(Base):
    """Remediation tracking and workflow"""
    __tablename__ = 'remediation'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey('tenants.id'), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey('findings.id'), nullable=False, unique=True, index=True)
    
    # Remediation details
    status = Column(String(50), nullable=False, default='open', index=True)  # open, acknowledged, in_progress, fixed, verified
    recommended_action = Column(String(2000), nullable=True)
    actual_action = Column(String(2000), nullable=True)
    assigned_to = Column(String(255), nullable=True)
    
    # SLA tracking
    start_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    sla_exceeded = Column(Boolean, nullable=False, default=False)
    
    # Timestamps
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    tenant = relationship("Tenant", back_populates="remediations")
    finding = relationship("Finding", back_populates="remediation")

class AuditTrail(Base):
    """Immutable audit log of all actions"""
    __tablename__ = 'audit_trail'
    
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id = Column(String(36), ForeignKey('tenants.id'), nullable=False, index=True)
    
    # Action tracking
    action = Column(String(100), nullable=False)  # create_baseline, detect_drift, attest_finding, remediate
    resource_type = Column(String(50), nullable=False)  # finding, baseline, remediation
    resource_id = Column(String(36), nullable=True, index=True)
    
    # Change tracking
    old_value = Column(JSON, nullable=True)
    new_value = Column(JSON, nullable=True)
    
    # Request context
    actor = Column(String(255), nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    
    # Cryptographic proof
    sha256_hash = Column(String(64), nullable=False)  # Hash of this log entry
    
    # Timestamps (immutable)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)

# ============================================
# DATABASE CONNECTION & SESSION MANAGEMENT
# ============================================

class DatabaseManager:
    """Manages PostgreSQL connection pooling and sessions"""
    
    def __init__(self, database_url: str, max_connections: int = 100, pool_recycle: int = 3600):
        """
        Initialize database connection pool
        
        Args:
            database_url: PostgreSQL connection string
                Example: postgresql://user:password@rds-proxy.c123xyz.ng.0001.us-east-1.rds.amazonaws.com:5432/blueprintshield
            max_connections: Max connections in pool
            pool_recycle: Recycle connections after N seconds
        """
        self.engine = create_engine(
            database_url,
            pool_size=max_connections // 2,
            max_overflow=max_connections // 2,
            pool_recycle=pool_recycle,
            pool_pre_ping=True,  # Verify connections before using
            echo=False,
            connect_args={'connect_timeout': 5}
        )
        
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        
        logger.info(f"Database connection pool initialized (max_connections={max_connections})")
    
    def init_db(self):
        """Create all tables"""
        Base.metadata.create_all(bind=self.engine)
        logger.info("Database tables initialized")
    
    @contextmanager
    def get_session(self):
        """Context manager for database sessions (auto-commit, auto-rollback)"""
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception as e:
            session.rollback()
            logger.error(f"Database transaction failed: {str(e)}")
            raise
        finally:
            session.close()

# ============================================
# ORM REPOSITORY FUNCTIONS
# ============================================

class FindingsRepository:
    """Data access layer for findings"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
    
    def save_finding(self, tenant_id: str, finding_dict: dict) -> Finding:
        """Save a new finding to database"""
        try:
            with self.db_manager.get_session() as session:
                finding = Finding(
                    tenant_id=tenant_id,
                    resource_id=finding_dict.get('resource_id'),
                    resource_type=finding_dict.get('resource_type', 'unknown'),
                    drift_type=finding_dict.get('drift_type'),
                    severity=finding_dict.get('severity', 'MEDIUM'),
                    expected_value=str(finding_dict.get('expected_value')),
                    actual_value=str(finding_dict.get('actual_value')),
                    confidence=finding_dict.get('confidence', 0.8),
                    rule_id=finding_dict.get('rule_id'),
                    rule_version=finding_dict.get('rule_version'),
                    control_ids=finding_dict.get('control_ids'),
                )
                session.add(finding)
                session.flush()
                finding_id = finding.id
                
                logger.info(f"Finding saved: {finding_id}")
                return finding
        except Exception as e:
            logger.error(f"Failed to save finding: {str(e)}")
            raise
    
    def get_finding(self, tenant_id: str, finding_id: str) -> Finding:
        """Retrieve a finding by ID"""
        with self.db_manager.get_session() as session:
            finding = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.id == finding_id
            ).first()
            return finding
    
    def get_findings_by_status(self, tenant_id: str, status: str) -> list:
        """Get all findings with specific status"""
        with self.db_manager.get_session() as session:
            findings = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.status == status
            ).order_by(Finding.created_at.desc()).all()
            return findings
    
    def get_findings_by_severity(self, tenant_id: str, severity: str) -> list:
        """Get all findings with specific severity"""
        with self.db_manager.get_session() as session:
            findings = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.severity == severity
            ).order_by(Finding.created_at.desc()).all()
            return findings
    
    def update_finding_status(self, tenant_id: str, finding_id: str, new_status: str) -> Finding:
        """Update finding status (for remediation tracking)"""
        with self.db_manager.get_session() as session:
            finding = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.id == finding_id
            ).first()
            
            if finding:
                finding.status = new_status
                finding.updated_at = datetime.utcnow()
                session.flush()
                logger.info(f"Finding {finding_id} status updated to {new_status}")
            
            return finding
    
    def mark_false_positive(self, tenant_id: str, finding_id: str) -> Finding:
        """Mark a finding as false positive"""
        with self.db_manager.get_session() as session:
            finding = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.id == finding_id
            ).first()
            
            if finding:
                finding.false_positive = True
                finding.status = 'verified'
                session.flush()
                logger.info(f"Finding {finding_id} marked as false positive")
            
            return finding
    
    def get_false_positive_count(self, tenant_id: str, rule_id: str = None) -> int:
        """Count false positives (for learning loop)"""
        with self.db_manager.get_session() as session:
            query = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.false_positive == True
            )
            
            if rule_id:
                query = query.filter(Finding.rule_id == rule_id)
            
            count = query.count()
            return count
    
    def get_false_positive_rate(self, tenant_id: str, rule_id: str = None) -> float:
        """Calculate false positive rate (0.0-1.0)"""
        with self.db_manager.get_session() as session:
            query_fp = session.query(Finding).filter(
                Finding.tenant_id == tenant_id,
                Finding.false_positive == True
            )
            
            query_total = session.query(Finding).filter(
                Finding.tenant_id == tenant_id
            )
            
            if rule_id:
                query_fp = query_fp.filter(Finding.rule_id == rule_id)
                query_total = query_total.filter(Finding.rule_id == rule_id)
            
            fp_count = query_fp.count()
            total_count = query_total.count()
            
            if total_count == 0:
                return 0.0
            
            return fp_count / total_count

class RemediationRepository:
    """Data access layer for remediations"""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
    
    def create_remediation(self, tenant_id: str, finding_id: str, recommended_action: str) -> Remediation:
        """Create remediation task"""
        with self.db_manager.get_session() as session:
            remediation = Remediation(
                tenant_id=tenant_id,
                finding_id=finding_id,
                recommended_action=recommended_action,
                status='open'
            )
            session.add(remediation)
            session.flush()
            logger.info(f"Remediation created for finding {finding_id}")
            return remediation
    
    def get_remediation_success_rate(self, tenant_id: str) -> float:
        """Calculate % of remediations completed successfully"""
        with self.db_manager.get_session() as session:
            total = session.query(Remediation).filter(
                Remediation.tenant_id == tenant_id
            ).count()
            
            completed = session.query(Remediation).filter(
                Remediation.tenant_id == tenant_id,
                Remediation.status == 'verified'
            ).count()
            
            if total == 0:
                return 0.0
            
            return completed / total

# ============================================
# EXAMPLE USAGE
# ============================================

"""
from blueprintshield.persistence.models import (
    DatabaseManager,
    FindingsRepository,
    RemediationRepository
)

# 1. Initialize database connection
db_manager = DatabaseManager(
    database_url="postgresql://user:pass@rds-proxy.endpoint:5432/blueprintshield",
    max_connections=100
)
db_manager.init_db()

# 2. Create repository
findings_repo = FindingsRepository(db_manager)

# 3. Save a finding
finding_data = {
    'resource_id': 'arn:aws:s3:::my-bucket',
    'resource_type': 'aws_s3_bucket',
    'drift_type': 'encryption_disabled',
    'severity': 'CRITICAL',
    'expected_value': 'encryption=true',
    'actual_value': 'encryption=false',
    'rule_id': 's3_encryption_required'
}
finding = findings_repo.save_finding(tenant_id='abc123', finding_dict=finding_data)

# 4. Retrieve findings
open_findings = findings_repo.get_findings_by_status('abc123', 'open')
critical_findings = findings_repo.get_findings_by_severity('abc123', 'CRITICAL')

# 5. Update status
findings_repo.update_finding_status('abc123', finding.id, 'in_progress')

# 6. Track remediation
remediation_repo = RemediationRepository(db_manager)
remediation_repo.create_remediation('abc123', finding.id, 'Enable S3 encryption')

# 7. Get metrics
fp_rate = findings_repo.get_false_positive_rate('abc123')
success_rate = remediation_repo.get_remediation_success_rate('abc123')

print(f"False Positive Rate: {fp_rate * 100}%")
print(f"Remediation Success: {success_rate * 100}%")
"""
