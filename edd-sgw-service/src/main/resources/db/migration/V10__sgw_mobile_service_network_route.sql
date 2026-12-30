-- V10: 售后服务网点移动路由登记（EDD-SGW-DSN-CR-010 / EDD-SGW-REQ-CR-010 US-023）
-- ===========================================================================
-- 登记内容（仅数据，无 DDL）：
--   · 路由 `mobile-service-network-v1`：`/api/mobile/service-network/**` → SERVICE / `afs-asc`，
--     复用既有策略 `sgw-mobile-user`（AUTHENTICATED + MOBILE），优先级 273
--     （避开 V3/V4/V6/V7/V8/V9 已占用优先级，接 V8=271 / V9=272）。
--   · 不新增认证策略、不新增访问模式、不新增错误码。
--
-- 鉴权语义（复用既有 AUTHENTICATED 能力）：
--   · 无令牌 → 401 `SGW-401001`，不转发；
--   · 无效/过期令牌 → 401 `SGW-401001`，不降级；
--   · client_type 非 MOBILE → 403 `SGW-403001`；
--   · 有效 MOBILE 令牌 → 注入 X-User-Id/X-Session-Id/X-Scope（有 vehicle_id 时 X-Vin），
--     重写 X-Client-*，写 X-Identity-Source=CIAM，剔除伪造受信身份头；
--   · 路径不重写（下游 Controller 基路径即 /api/mobile/service-network/v1）。
--
-- 幂等与回滚（沿用 V3/V4/V6/V7/V8/V9 种子口径）：
--   · INSERT ... SELECT ... FROM DUAL WHERE NOT EXISTS → 重跑不产生重复行；
--   · 不覆盖管理员已在 MPT 修改的同编码行；只写草稿，不自动发布（发布仍需管理员在
--     MPT 显式创建配置版本并发布）。
--   · 回滚：新增后续版本迁移将本路由置 enabled=0 / row_valid=0 并发布一次，
--     禁止 DELETE，禁止修改本文件（Flyway validate-on-migrate=true）。
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- R32 售后服务网点移动路由（AFS-ASC，AUTHENTICATED + MOBILE，复用 sgw-mobile-user）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-service-network-v1', '手机售后服务网点',
       'EDD-SGW-DSN-CR-010：/api/mobile/service-network/** → afs-asc；复用 sgw-mobile-user（AUTHENTICATED + MOBILE）',
       273, 1,
       '{"paths":["/api/mobile/service-network/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'afs-asc', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-service-network-v1');
