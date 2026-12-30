/**
 * Client-Side Syntactic Validation Module (Latency Hiding Layer)
 * INT1405 - Lecture 01: Client-Server Form-Validation Split Layout
 *
 * Mã kiểm tra định dạng được "ship" về trình duyệt để phản hồi lỗi tức thì (~0 ms),
 * tránh gửi các gói tin lỗi vô ích qua mạng WAN có độ trễ cao.
 * Lưu ý bảo mật: Đây KHÔNG phải lớp bảo vệ cuối cùng — Server luôn re-validate.
 */

(function (global) {
  "use strict";

  const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;
  const EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
  const PHONE_RE = /^(0|\+84)[0-9]{9}$/;

  function validateRegistrationClient(data) {
    const t0 = performance.now();
    const errors = {};

    const username = String(data.username ?? "").trim();
    const email = String(data.email ?? "").trim();
    const password = String(data.password ?? "");
    const confirmPassword = String(data.confirm_password ?? "");
    const rawAge = String(data.age ?? "").trim();
    const phone = String(data.phone ?? "").trim().replace(/[\s-]/g, "");

    // 1. Username
    if (!username) {
      errors.username = "Tên đăng nhập không được để trống.";
    } else if (!USERNAME_RE.test(username)) {
      errors.username = "Tên đăng nhập phải dài 3–20 ký tự, chỉ gồm chữ, số và dấu '_'.";
    }

    // 2. Email
    if (!email) {
      errors.email = "Email không được để trống.";
    } else if (email.length > 100 || !EMAIL_RE.test(email)) {
      errors.email = "Định dạng email không hợp lệ (ví dụ: sv@student.ptithcm.edu.vn).";
    }

    // 3. Password
    if (!password) {
      errors.password = "Mật khẩu không được để trống.";
    } else if (password.length < 8 || password.length > 64) {
      errors.password = "Mật khẩu phải có độ dài từ 8 đến 64 ký tự.";
    } else if (/\s/.test(password)) {
      errors.password = "Mật khẩu không được chứa khoảng trắng.";
    } else if (!(/[A-Z]/.test(password) && /[a-z]/.test(password) && /[0-9]/.test(password))) {
      errors.password = "Mật khẩu phải có ít nhất 1 chữ hoa, 1 chữ thường và 1 chữ số.";
    }

    // 4. Confirm Password
    if (!confirmPassword) {
      errors.confirm_password = "Vui lòng nhập xác nhận mật khẩu.";
    } else if (confirmPassword !== password) {
      errors.confirm_password = "Mật khẩu xác nhận không khớp.";
    }

    // 5. Age
    if (!rawAge) {
      errors.age = "Tuổi không được để trống.";
    } else if (!/^-?\d+$/.test(rawAge)) {
      errors.age = "Tuổi phải là số nguyên hợp lệ (16–100).";
    } else {
      const ageNum = Number(rawAge);
      if (ageNum < 16 || ageNum > 100) {
        errors.age = "Tuổi phải nằm trong khoảng từ 16 đến 100.";
      }
    }

    // 6. Phone
    if (!phone) {
      errors.phone = "Số điện thoại không được để trống.";
    } else if (!PHONE_RE.test(phone)) {
      errors.phone = "Số điện thoại không hợp lệ (ví dụ: 0912345678 hoặc +84912345678).";
    }

    const elapsedMs = Number((performance.now() - t0).toFixed(3));
    return {
      isValid: Object.keys(errors).length === 0,
      errors,
      elapsedMs,
    };
  }

  global.ClientValidator = {
    validateRegistrationClient,
  };
})(window);
