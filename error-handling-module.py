# blueprintshield/error_handling.py
# Production-grade error handling with input validation, safe calculations, retry logic

import logging
import time
from typing import Any, Dict, List, Optional, Union
from functools import wraps
import json

logger = logging.getLogger(__name__)

# ============================================
# CUSTOM EXCEPTIONS
# ============================================

class BlueprintShieldError(Exception):
    """Base exception for BlueprintShield"""
    pass

class ValidationError(BlueprintShieldError):
    """Input validation failed"""
    pass

class DatabaseError(BlueprintShieldError):
    """Database operation failed"""
    pass

class APIError(BlueprintShieldError):
    """External API call failed"""
    pass

class CalculationError(BlueprintShieldError):
    """Calculation/arithmetic failed"""
    pass

# ============================================
# INPUT VALIDATION
# ============================================

class InputValidator:
    """Validates all inputs before processing"""
    
    @staticmethod
    def validate_dict(data: Any, field_name: str = "input") -> Dict:
        """Ensure input is a non-null dictionary"""
        if data is None:
            raise ValidationError(f"{field_name} cannot be None")
        if not isinstance(data, dict):
            raise ValidationError(f"{field_name} must be dict, got {type(data).__name__}")
        if len(data) == 0:
            raise ValidationError(f"{field_name} cannot be empty")
        return data
    
    @staticmethod
    def validate_list(data: Any, field_name: str = "input") -> List:
        """Ensure input is a non-null list"""
        if data is None:
            raise ValidationError(f"{field_name} cannot be None")
        if not isinstance(data, list):
            raise ValidationError(f"{field_name} must be list, got {type(data).__name__}")
        return data
    
    @staticmethod
    def validate_string(data: Any, field_name: str = "input") -> str:
        """Ensure input is a non-null string"""
        if data is None:
            raise ValidationError(f"{field_name} cannot be None")
        if not isinstance(data, str):
            raise ValidationError(f"{field_name} must be str, got {type(data).__name__}")
        if len(data.strip()) == 0:
            raise ValidationError(f"{field_name} cannot be empty")
        return data
    
    @staticmethod
    def validate_number(data: Any, field_name: str = "input", min_val: float = None, max_val: float = None) -> Union[int, float]:
        """Ensure input is a valid number"""
        if data is None:
            raise ValidationError(f"{field_name} cannot be None")
        if not isinstance(data, (int, float)):
            raise ValidationError(f"{field_name} must be number, got {type(data).__name__}")
        
        if min_val is not None and data < min_val:
            raise ValidationError(f"{field_name} must be >= {min_val}, got {data}")
        if max_val is not None and data > max_val:
            raise ValidationError(f"{field_name} must be <= {max_val}, got {data}")
        
        return data
    
    @staticmethod
    def validate_required_fields(data: Dict, required_fields: List[str]) -> Dict:
        """Check that all required fields are present"""
        InputValidator.validate_dict(data, "data")
        
        missing = [f for f in required_fields if f not in data or data[f] is None]
        if missing:
            raise ValidationError(f"Missing required fields: {', '.join(missing)}")
        
        return data

# ============================================
# SAFE CALCULATIONS
# ============================================

class SafeCalculator:
    """Arithmetic operations that never crash"""
    
    @staticmethod
    def safe_divide(numerator: Union[int, float], denominator: Union[int, float], 
                   default: Union[int, float] = 0) -> Union[int, float]:
        """Divide safely (never divide by zero)"""
        try:
            if denominator == 0:
                logger.warning(f"Division by zero: {numerator}/{denominator}, returning {default}")
                return default
            result = numerator / denominator
            return result
        except Exception as e:
            logger.error(f"Division failed: {numerator}/{denominator}: {str(e)}")
            return default
    
    @staticmethod
    def safe_percentage(count: int, total: int, default: int = 0) -> int:
        """Calculate percentage safely"""
        try:
            InputValidator.validate_number(count, "count", min_val=0)
            InputValidator.validate_number(total, "total", min_val=0)
            
            if total == 0:
                logger.warning(f"Cannot calculate percentage: total=0")
                return default
            
            percentage = (count * 100) / total
            return round(percentage, 2)
        except Exception as e:
            logger.error(f"Percentage calculation failed: {count}/{total}: {str(e)}")
            return default
    
    @staticmethod
    def safe_sum(values: List[Union[int, float]], default: Union[int, float] = 0) -> Union[int, float]:
        """Sum a list safely"""
        try:
            if not isinstance(values, list):
                return default
            if len(values) == 0:
                return default
            return sum(values)
        except Exception as e:
            logger.error(f"Sum calculation failed: {str(e)}")
            return default
    
    @staticmethod
    def safe_average(values: List[Union[int, float]], default: Union[int, float] = 0) -> Union[int, float]:
        """Calculate average safely"""
        try:
            if not isinstance(values, list) or len(values) == 0:
                return default
            return sum(values) / len(values)
        except Exception as e:
            logger.error(f"Average calculation failed: {str(e)}")
            return default

# ============================================
# ERROR HANDLING DECORATORS
# ============================================

def handle_errors(func):
    """Decorator that wraps function and catches all exceptions"""
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValidationError as e:
            logger.error(f"Validation error in {func.__name__}: {str(e)}")
            raise
        except DatabaseError as e:
            logger.error(f"Database error in {func.__name__}: {str(e)}")
            raise
        except APIError as e:
            logger.error(f"API error in {func.__name__}: {str(e)}")
            raise
        except Exception as e:
            logger.error(f"Unexpected error in {func.__name__}: {str(e)}", exc_info=True)
            raise BlueprintShieldError(f"Error in {func.__name__}: {str(e)}")
    return wrapper

def retry_on_failure(max_attempts: int = 3, initial_delay: float = 1.0):
    """Decorator that retries function with exponential backoff"""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            delay = initial_delay
            last_exception = None
            
            for attempt in range(1, max_attempts + 1):
                try:
                    logger.info(f"Attempt {attempt}/{max_attempts} for {func.__name__}")
                    return func(*args, **kwargs)
                except (DatabaseError, APIError) as e:
                    last_exception = e
                    
                    if attempt >= max_attempts:
                        logger.error(f"All {max_attempts} attempts failed for {func.__name__}")
                        raise
                    
                    logger.warning(f"{func.__name__} failed, retrying in {delay}s: {str(e)}")
                    time.sleep(delay)
                    delay *= 2  # Exponential backoff
            
            raise last_exception or BlueprintShieldError(f"Unknown error in {func.__name__}")
        return wrapper
    return decorator

# ============================================
# SAFE DATABASE OPERATIONS
# ============================================

class SafeDatabaseOps:
    """Database operations with error handling and retry logic"""
    
    @staticmethod
    @retry_on_failure(max_attempts=3, initial_delay=1.0)
    def execute_query(connection, query: str, params: Dict = None) -> List[Dict]:
        """Execute database query with retries"""
        try:
            InputValidator.validate_string(query, "query")
            
            if params:
                InputValidator.validate_dict(params, "params")
            
            if connection is None:
                raise DatabaseError("Database connection is None")
            
            cursor = connection.cursor()
            cursor.execute(query, params or {})
            
            columns = [desc[0] for desc in cursor.description]
            results = [dict(zip(columns, row)) for row in cursor.fetchall()]
            
            logger.info(f"Query returned {len(results)} rows")
            return results
            
        except DatabaseError:
            raise
        except Exception as e:
            logger.error(f"Query execution failed: {str(e)}")
            raise DatabaseError(f"Query failed: {str(e)}")
    
    @staticmethod
    @retry_on_failure(max_attempts=3, initial_delay=1.0)
    def execute_insert(connection, table: str, data: Dict) -> bool:
        """Insert row with retries"""
        try:
            InputValidator.validate_string(table, "table")
            InputValidator.validate_dict(data, "data")
            
            if connection is None:
                raise DatabaseError("Database connection is None")
            
            columns = ', '.join(data.keys())
            placeholders = ', '.join([f'%({k})s' for k in data.keys()])
            query = f"INSERT INTO {table} ({columns}) VALUES ({placeholders})"
            
            cursor = connection.cursor()
            cursor.execute(query, data)
            connection.commit()
            
            logger.info(f"Inserted 1 row into {table}")
            return True
            
        except DatabaseError:
            raise
        except Exception as e:
            logger.error(f"Insert failed: {str(e)}")
            raise DatabaseError(f"Insert into {table} failed: {str(e)}")

# ============================================
# SAFE API OPERATIONS
# ============================================

class SafeAPIClient:
    """API calls with error handling and caching"""
    
    def __init__(self, cache: Dict = None):
        self.cache = cache or {}
    
    @retry_on_failure(max_attempts=3, initial_delay=1.0)
    def make_request(self, url: str, method: str = "GET", timeout: int = 5, 
                    params: Dict = None, data: Dict = None) -> Dict:
        """Make API request with retries and timeout"""
        try:
            import requests
            
            InputValidator.validate_string(url, "url")
            InputValidator.validate_string(method, "method")
            InputValidator.validate_number(timeout, "timeout", min_val=1)
            
            # Check cache first
            cache_key = f"{method}:{url}"
            if cache_key in self.cache:
                logger.info(f"Cache hit: {cache_key}")
                return self.cache[cache_key]
            
            # Make request
            response = requests.request(
                method=method,
                url=url,
                params=params,
                json=data,
                timeout=timeout
            )
            
            response.raise_for_status()
            result = response.json()
            
            # Cache result
            self.cache[cache_key] = result
            
            logger.info(f"API request successful: {method} {url}")
            return result
            
        except Exception as e:
            logger.error(f"API request failed: {str(e)}")
            
            # Return cached result if available
            cache_key = f"{method}:{url}"
            if cache_key in self.cache:
                logger.warning(f"API failed, using cached result: {cache_key}")
                return self.cache[cache_key]
            
            raise APIError(f"API request failed: {str(e)}")

# ============================================
# EXAMPLE USAGE
# ============================================

"""
from blueprintshield.error_handling import (
    InputValidator,
    SafeCalculator,
    SafeDatabaseOps,
    SafeAPIClient,
    handle_errors,
    retry_on_failure,
    ValidationError
)

# 1. INPUT VALIDATION
try:
    findings = InputValidator.validate_dict(user_input, "findings")
    required = ["resource_id", "severity", "status"]
    InputValidator.validate_required_fields(findings, required)
except ValidationError as e:
    print(f"Invalid input: {e}")

# 2. SAFE CALCULATIONS
total_findings = 100
false_positives = 0

fp_rate = SafeCalculator.safe_percentage(false_positives, total_findings, default=0)
print(f"False positive rate: {fp_rate}%")  # Won't crash if total=0

# 3. DATABASE WITH RETRY
@handle_errors
@retry_on_failure(max_attempts=3)
def save_finding(connection, finding_dict):
    return SafeDatabaseOps.execute_insert(connection, "findings", finding_dict)

# 4. API WITH CACHE
api_client = SafeAPIClient()
try:
    response = api_client.make_request("https://api.example.com/findings", timeout=5)
except APIError as e:
    print(f"API failed, check cache: {e}")
"""
