#!/usr/bin/env python3
# blueprintshield_starter.py
# Simple starter script to audit your infrastructure locally
# Usage: python blueprintshield_starter.py

import json
import sys
from datetime import datetime

# ============================================
# IMPORT THE 6 MODULES YOU DOWNLOADED
# ============================================

# Import error handling (prevents crashes)
try:
    from error_handling import (
        InputValidator,
        SafeCalculator,
        ValidationError
    )
    print("✅ Error handling module loaded")
except ImportError:
    print("⚠️  Error handling module not found. Make sure error-handling-module.py is in same folder")
    sys.exit(1)

# Import compliance mappings (maps findings to controls)
try:
    with open('compliance-mappings.json', 'r') as f:
        COMPLIANCE_DB = json.load(f)
    print("✅ Compliance mappings loaded (20+ finding types)")
except FileNotFoundError:
    print("⚠️  compliance-mappings.json not found")
    sys.exit(1)

# ============================================
# SIMPLE INFRASTRUCTURE AUDIT
# ============================================

class SimpleAuditor:
    """Basic auditor for personal infrastructure use"""
    
    def __init__(self):
        self.findings = []
        self.start_time = datetime.utcnow()
    
    def audit_s3_bucket(self, bucket_config: dict) -> None:
        """Check S3 bucket for common misconfigurations"""
        
        try:
            # Validate input
            bucket_config = InputValidator.validate_dict(bucket_config, "bucket_config")
            
            bucket_name = bucket_config.get("name", "unknown")
            
            print(f"\n📦 Checking S3 bucket: {bucket_name}")
            
            # Check 1: Encryption disabled
            if not bucket_config.get("encryption", False):
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "s3_encryption_disabled",
                    "resource": bucket_name,
                    "severity": "CRITICAL",
                    "expected": "encryption = true",
                    "actual": "encryption = false"
                }
                self.findings.append(finding)
                print(f"  ❌ S3 Encryption Disabled (CRITICAL)")
            else:
                print(f"  ✅ S3 Encryption Enabled")
            
            # Check 2: Public access
            if not bucket_config.get("public_access_block", False):
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "s3_public_access",
                    "resource": bucket_name,
                    "severity": "CRITICAL",
                    "expected": "public_access_block = true",
                    "actual": "public_access_block = false"
                }
                self.findings.append(finding)
                print(f"  ❌ Public Access Not Blocked (CRITICAL)")
            else:
                print(f"  ✅ Public Access Blocked")
            
            # Check 3: Versioning
            if not bucket_config.get("versioning", False):
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "s3_versioning_disabled",
                    "resource": bucket_name,
                    "severity": "MEDIUM",
                    "expected": "versioning = true",
                    "actual": "versioning = false"
                }
                self.findings.append(finding)
                print(f"  ⚠️  Versioning Disabled (MEDIUM)")
            else:
                print(f"  ✅ Versioning Enabled")
        
        except ValidationError as e:
            print(f"  ❌ Validation error: {e}")
    
    def audit_rds_database(self, db_config: dict) -> None:
        """Check RDS database for common misconfigurations"""
        
        try:
            db_config = InputValidator.validate_dict(db_config, "db_config")
            
            db_name = db_config.get("identifier", "unknown")
            
            print(f"\n🗄️  Checking RDS Database: {db_name}")
            
            # Check 1: Publicly accessible
            if db_config.get("publicly_accessible", False):
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "rds_public_access",
                    "resource": db_name,
                    "severity": "CRITICAL",
                    "expected": "publicly_accessible = false",
                    "actual": "publicly_accessible = true"
                }
                self.findings.append(finding)
                print(f"  ❌ RDS Publicly Accessible (CRITICAL)")
            else:
                print(f"  ✅ RDS Not Public")
            
            # Check 2: Encryption
            if not db_config.get("storage_encrypted", False):
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "rds_encryption_disabled",
                    "resource": db_name,
                    "severity": "HIGH",
                    "expected": "storage_encrypted = true",
                    "actual": "storage_encrypted = false"
                }
                self.findings.append(finding)
                print(f"  ❌ RDS Encryption Disabled (HIGH)")
            else:
                print(f"  ✅ RDS Encryption Enabled")
            
            # Check 3: Backups
            backup_days = db_config.get("backup_retention_period", 0)
            if backup_days == 0:
                finding = {
                    "id": f"finding-{len(self.findings) + 1}",
                    "type": "rds_backup_disabled",
                    "resource": db_name,
                    "severity": "HIGH",
                    "expected": "backup_retention_period >= 7",
                    "actual": "backup_retention_period = 0"
                }
                self.findings.append(finding)
                print(f"  ❌ RDS Backups Disabled (HIGH)")
            else:
                print(f"  ✅ RDS Backups Enabled ({backup_days} days)")
        
        except ValidationError as e:
            print(f"  ❌ Validation error: {e}")
    
    def get_compliance_controls(self, finding_type: str) -> dict:
        """Look up compliance controls for a finding"""
        
        try:
            mappings = COMPLIANCE_DB.get("compliance_mappings", {})
            finding_config = mappings.get(finding_type, {})
            
            return {
                "cis": finding_config.get("cis", []),
                "soc2": finding_config.get("soc2", []),
                "iso27001": finding_config.get("iso27001", [])
            }
        except Exception as e:
            print(f"Error getting compliance controls: {e}")
            return {}
    
    def calculate_risk_score(self, impact: int, exploitability: int, likelihood: int) -> float:
        """Calculate risk score using SafeCalculator"""
        
        # Safe calculations (won't crash on bad input)
        impact = SafeCalculator.safe_divide(impact, 10, default=0)  # Normalize 0-1
        exploitability = SafeCalculator.safe_divide(exploitability, 10, default=0)
        likelihood = SafeCalculator.safe_divide(likelihood, 10, default=0)
        
        score = (impact * 0.4) + (exploitability * 0.3) + (likelihood * 0.3)
        return score * 10  # Scale back to 0-10
    
    def print_report(self) -> None:
        """Print audit report"""
        
        elapsed = (datetime.utcnow() - self.start_time).total_seconds()
        
        print("\n" + "="*60)
        print("BLUEPRINTSHIELD AUDIT REPORT")
        print("="*60)
        
        if not self.findings:
            print("\n✅ No findings detected!")
            print("Your infrastructure looks good.")
        else:
            print(f"\n⚠️  Found {len(self.findings)} findings:")
            print("")
            
            # Group by severity
            critical = [f for f in self.findings if f["severity"] == "CRITICAL"]
            high = [f for f in self.findings if f["severity"] == "HIGH"]
            medium = [f for f in self.findings if f["severity"] == "MEDIUM"]
            
            if critical:
                print(f"🔴 CRITICAL ({len(critical)}):")
                for f in critical:
                    controls = self.get_compliance_controls(f["type"])
                    print(f"  • {f['type']} on {f['resource']}")
                    if controls.get("cis"):
                        print(f"    CIS: {[c['control_id'] for c in controls['cis']]}")
                print("")
            
            if high:
                print(f"🟠 HIGH ({len(high)}):")
                for f in high:
                    print(f"  • {f['type']} on {f['resource']}")
                print("")
            
            if medium:
                print(f"🟡 MEDIUM ({len(medium)}):")
                for f in medium:
                    print(f"  • {f['type']} on {f['resource']}")
                print("")
        
        print(f"Scan completed in {elapsed:.2f}s")
        print(f"Report generated: {self.start_time.isoformat()}Z")
        print("="*60)
    
    def export_json(self, filename: str = "audit_report.json") -> None:
        """Export findings to JSON"""
        
        report = {
            "timestamp": self.start_time.isoformat(),
            "findings_count": len(self.findings),
            "findings": self.findings,
            "summary": {
                "critical": len([f for f in self.findings if f["severity"] == "CRITICAL"]),
                "high": len([f for f in self.findings if f["severity"] == "HIGH"]),
                "medium": len([f for f in self.findings if f["severity"] == "MEDIUM"]),
            }
        }
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n✅ Report exported to {filename}")

# ============================================
# EXAMPLE USAGE
# ============================================

def main():
    print("\n" + "="*60)
    print("BLUEPRINTSHIELD LOCAL AUDITOR")
    print("="*60)
    
    # Create auditor
    auditor = SimpleAuditor()
    
    # Example 1: Audit an S3 bucket (with security issues)
    s3_bucket_bad = {
        "name": "my-data-bucket",
        "encryption": False,  # ❌ Issue
        "public_access_block": False,  # ❌ Issue
        "versioning": True
    }
    auditor.audit_s3_bucket(s3_bucket_bad)
    
    # Example 2: Audit an S3 bucket (properly configured)
    s3_bucket_good = {
        "name": "prod-backup-bucket",
        "encryption": True,  # ✅ Good
        "public_access_block": True,  # ✅ Good
        "versioning": True
    }
    auditor.audit_s3_bucket(s3_bucket_good)
    
    # Example 3: Audit an RDS database (with issues)
    rds_db_bad = {
        "identifier": "prod-database",
        "publicly_accessible": True,  # ❌ Issue
        "storage_encrypted": False,  # ❌ Issue
        "backup_retention_period": 0  # ❌ Issue
    }
    auditor.audit_rds_database(rds_db_bad)
    
    # Example 4: Audit an RDS database (properly configured)
    rds_db_good = {
        "identifier": "internal-database",
        "publicly_accessible": False,  # ✅ Good
        "storage_encrypted": True,  # ✅ Good
        "backup_retention_period": 30  # ✅ Good
    }
    auditor.audit_rds_database(rds_db_good)
    
    # Print report
    auditor.print_report()
    
    # Export to JSON
    auditor.export_json("blueprint_audit_report.json")
    
    # Example: Calculate risk score
    print("\n" + "="*60)
    print("RISK SCORING EXAMPLE")
    print("="*60)
    
    # S3 encryption disabled
    score = auditor.calculate_risk_score(impact=10, exploitability=10, likelihood=9)
    severity = "CRITICAL" if score >= 8 else "HIGH" if score >= 6 else "MEDIUM"
    print(f"\nS3 Encryption Disabled:")
    print(f"  Risk Score: {score:.1f}/10")
    print(f"  Severity: {severity}")
    
    # Unused security group
    score = auditor.calculate_risk_score(impact=1, exploitability=1, likelihood=2)
    severity = "CRITICAL" if score >= 8 else "HIGH" if score >= 6 else "MEDIUM"
    print(f"\nUnused Security Group:")
    print(f"  Risk Score: {score:.1f}/10")
    print(f"  Severity: {severity}")

if __name__ == "__main__":
    main()
