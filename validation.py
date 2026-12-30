"""Authoritative server-side input validation rules for INT1405 Lab 01.

Tầng kiểm tra dữ liệu có thẩm quyền (Authoritative Validation) phía Server.
Mọi dữ liệu gửi lên đều PHẢI đi qua module này dù Client đã kiểm tra bằng
JavaScript hay chưa, nhằm ngăn chặn client tampering / bypass JS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Giới hạn kích thước payload JSON để chống gửi dữ liệu quá cỡ (DoS / tampering)
MAX_PAYLOAD_BYTES = 4096

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,20}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
PHONE_RE = re.compile(r"^(0|\+84)[0-9]{9}$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class ValidationResult:
    """Kết quả kiểm tra hợp lệ chuẩn hóa."""

    is_valid: bool
    errors: dict[str, str] = field(default_factory=dict)
    sanitized: dict[str, Any] = field(default_factory=dict)


def _as_clean_str(value: Any, field_name: str, errors: dict[str, str], strip: bool = True) -> str | None:
    """Kiểm tra kiểu chuỗi và chặn ký tự điều khiển (null byte, CRLF injection...)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        errors[field_name] = f"Trường '{field_name}' phải là chuỗi ký tự hợp lệ."
        return None
    if CONTROL_CHAR_RE.search(value):
        errors[field_name] = f"Trường '{field_name}' chứa ký tự điều khiển không hợp lệ."
        return None
    return value.strip() if strip else value


def validate_registration_payload(payload: Any) -> ValidationResult:
    """Kiểm tra toàn bộ dữ liệu đăng ký ở phía Server (Authoritative Re-validation).

    Các trường kiểm tra:
      - username: 3–20 ký tự, chỉ gồm chữ cái, số và dấu gạch dưới (_).
      - email: đúng định dạng email, tối đa 100 ký tự.
      - password: 8–64 ký tự, gồm ít nhất 1 chữ hoa, 1 chữ thường, 1 chữ số, không khoảng trắng.
      - confirm_password: phải trùng khớp với password.
      - age: số nguyên trong khoảng 16–100.
      - phone: số điện thoại Việt Nam hợp lệ (0xxxxxxxxx hoặc +84xxxxxxxxx).
    """
    if not isinstance(payload, dict):
        return ValidationResult(
            is_valid=False,
            errors={"payload": "Dữ liệu gửi lên phải là một JSON object hợp lệ."},
        )

    errors: dict[str, str] = {}
    sanitized: dict[str, Any] = {}

    # 1. Username
    username = _as_clean_str(payload.get("username"), "username", errors)
    if username is not None:
        if not username:
            errors["username"] = "Tên đăng nhập không được để trống."
        elif not USERNAME_RE.match(username):
            errors["username"] = "Tên đăng nhập phải dài 3–20 ký tự, chỉ gồm chữ, số và dấu '_'."
        else:
            sanitized["username"] = username

    # 2. Email
    email = _as_clean_str(payload.get("email"), "email", errors)
    if email is not None:
        if not email:
            errors["email"] = "Email không được để trống."
        elif len(email) > 100 or not EMAIL_RE.match(email):
            errors["email"] = "Định dạng email không hợp lệ (ví dụ: sv@student.ptithcm.edu.vn)."
        else:
            sanitized["email"] = email.lower()

    # 3. Password (không strip khoảng trắng để phát hiện mật khẩu chứa khoảng trắng)
    password = _as_clean_str(payload.get("password"), "password", errors, strip=False)
    if password is not None:
        if not password:
            errors["password"] = "Mật khẩu không được để trống."
        elif len(password) < 8 or len(password) > 64:
            errors["password"] = "Mật khẩu phải có độ dài từ 8 đến 64 ký tự."
        elif any(ch.isspace() for ch in password):
            errors["password"] = "Mật khẩu không được chứa khoảng trắng."
        elif not (
            any(ch.isupper() for ch in password)
            and any(ch.islower() for ch in password)
            and any(ch.isdigit() for ch in password)
        ):
            errors["password"] = "Mật khẩu phải có ít nhất 1 chữ hoa, 1 chữ thường và 1 chữ số."
        else:
            sanitized["password"] = password

    # 4. Confirm Password
    confirm_password = _as_clean_str(
        payload.get("confirm_password"), "confirm_password", errors, strip=False
    )
    if confirm_password is not None:
        if not confirm_password:
            errors["confirm_password"] = "Vui lòng nhập xác nhận mật khẩu."
        elif password is not None and confirm_password != password:
            errors["confirm_password"] = "Mật khẩu xác nhận không khớp."

    # 5. Age (chấp nhận int hoặc chuỗi số nguyên, từ chối bool/float)
    raw_age = payload.get("age")
    if raw_age is None or raw_age == "":
        errors["age"] = "Tuổi không được để trống."
    elif isinstance(raw_age, bool):
        errors["age"] = "Tuổi phải là số nguyên hợp lệ."
    else:
        try:
            if isinstance(raw_age, int):
                age_val = raw_age
            elif isinstance(raw_age, str) and re.fullmatch(r"\s*-?\d+\s*", raw_age):
                age_val = int(raw_age.strip())
            else:
                raise ValueError("Invalid age format")

            if age_val < 16 or age_val > 100:
                errors["age"] = "Tuổi phải nằm trong khoảng từ 16 đến 100."
            else:
                sanitized["age"] = age_val
        except ValueError:
            errors["age"] = "Tuổi phải là số nguyên hợp lệ (16–100)."

    # 6. Phone
    phone = _as_clean_str(payload.get("phone"), "phone", errors)
    if phone is not None:
        normalized_phone = re.sub(r"[\s\-]", "", phone)
        if not normalized_phone:
            errors["phone"] = "Số điện thoại không được để trống."
        elif not PHONE_RE.match(normalized_phone):
            errors["phone"] = "Số điện thoại không hợp lệ (ví dụ: 0912345678 hoặc +84912345678)."
        else:
            sanitized["phone"] = normalized_phone

    return ValidationResult(
        is_valid=len(errors) == 0,
        errors=errors,
        sanitized=sanitized if len(errors) == 0 else {},
    )
