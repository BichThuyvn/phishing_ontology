-- Nâng quyền từ user lên admin, test trên /docs
UPDATE users 
SET role = 'admin', updated_at = NOW() 
WHERE email = 'admin@example.com';

-- Kiểm tra lại kết quả ngay sau khi cập nhật
SELECT id, email, full_name, role, is_active 
FROM users 
WHERE email = 'admin@example.com';
