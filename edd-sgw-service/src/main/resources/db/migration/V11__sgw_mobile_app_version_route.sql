-- V11: App版本检查移动匿名路由登记（EDD-SGW-DSN-CR-011 / EDD-SGW-REQ-CR-011 US-024）
-- ===========================================================================
-- 登记内容（仅数据，无 DDL）：
--   · 路由 `mobile-app-version-v1`：`/api/mobile/app/version/v1/**` → SERVICE / `mkt-cms`，
--     复用既有策略 `sgw-anon-mobile-content`（ANONYMOUS），优先级 274
--     （避开 V3/V4/V6/V7/V8/V9/V10 已占用优先级，接 V10=273）。
--   · 不新增认证策略、不新增访问模式、不新增错误码、不新增 DDL。
--
-- 鉴权语义（复用既有 ANONYMOUS 能力）：
--   · 无需 Authorization；无令牌/无身份可访问；
--   · 匿名分支剔除伪造受信身份头与内部签名头，不注入任何身份头；
--   · 保留声明型 X-Client-Id/X-Client-Type/X-Device-Id（空值清理），
--     写入 X-Identity-Source=DECLARED；
--   · 不校验/不依赖令牌，不因坏令牌返回 SGW-401001；
--   · 路径不重写（下游 Controller 基路径即 /api/mobile/app/version/v1），query 原样透传。
--
-- 幂等与回滚：
--   · INSERT ... SELECT ... FROM DUAL WHERE NOT EXISTS → 重跑不产生重复行；
--   · 不覆盖管理员已在 MPT 修改的同编码行；只写草稿，不自动发布；
--   · 回滚：新增后续版本迁移将本路由置 enabled=0 / row_valid=0 并发布一次，
--     禁止 DELETE，禁止修改本文件（Flyway validate-on-migrate=true）。
-- ===========================================================================
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-app-version-v1', '手机App版本检查',
       'EDD-SGW-DSN-CR-011：/api/mobile/app/version/v1/** → mkt-cms；匿名只读（复用 sgw-anon-mobile-content）',
       274, 1,
       '{"paths":["/api/mobile/app/version/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-cms', NULL,
       NULL, 'sgw-anon-mobile-content', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-app-version-v1');
