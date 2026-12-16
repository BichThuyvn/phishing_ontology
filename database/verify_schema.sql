-- Liệt kê danh sách tất cả các bảng đã có trong public
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public'
ORDER BY table_name;

-- Kiểm tra xem 3 chỉ mục (index) 
SELECT indexname, tablename
FROM pg_indexes
WHERE schemaname = 'public'
  AND indexname IN (
    'idx_url_scans_user_created',
    'idx_url_scans_batch',
    'idx_user_feedbacks_status'
  );