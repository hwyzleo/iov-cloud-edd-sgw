-- V7: 服务页移动路由登记（EDD-SGW-DSN-CR-007 / EDD-SGW-REQ-CR-007 US-020）
-- ===========================================================================
-- 登记内容（仅数据，无 DDL）：
--   · P8 策略 `sgw-mobile-optional`：AccessMode=OPTIONAL，allowed_client_types=MOBILE，
--     credential_requirement=TOKEN，required_scopes/required_permissions 均为空。
--   · R29 路由 `mobile-service-v1`：`/api/mobile/service/v1/**` → SERVICE / `mkt-cms`，
--     绑定 `sgw-mobile-optional`，优先级 270（避开 V3/V4/V6 已占用优先级）。
--
-- 语义（复用既有 OPTIONAL 分支，不新增框架能力、不新增错误码）：
--   · 无 Authorization: Bearer → 匿名分支：剔除伪造受信身份头、不注入身份、写
--     X-Identity-Source=DECLARED，下游按匿名口径处理（mkt-cms 服务页可匿名读取）。
--   · 带有效 Bearer → CiamTokenVerifier 验签成功后注入既有受信身份头并写
--     X-Identity-Source=CIAM，同时执行 allowed_client_types=MOBILE 校验（不符 403）。
--   · 带无效/过期 Bearer → fail-closed 401 `SGW-401001`，绝不降级为匿名 200。
--   · 定向上下文（登录态/车主/绑定车辆/车型）由 mkt-cms 基于可信身份头向 TSP/VSO 求值，
--     SGW 不承载业务语义。
--
-- 幂等与回滚（沿用 V3/V4/V6 种子口径）：
--   · 全部 INSERT 为 INSERT ... SELECT ... FROM DUAL WHERE NOT EXISTS → 重跑不产生重复行；
--   · 不覆盖管理员已在 MPT 修改的同编码行；只写草稿，不自动发布（发布仍需显式
--     POST /api/config-versions，即管理员在 MPT 执行发布）。
--   · 回滚：新增下一版本迁移将本策略/路由置 enabled=0 / row_valid=0 并发布一次，
--     禁止 DELETE，禁止修改本文件（Flyway validate-on-migrate=true）。
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- P8 手机端可选认证（服务页）：无令牌匿名可读，带令牌必须验签成功并校验 MOBILE
--   credential_requirement 显式写 TOKEN（V5 默认值一致，OPTIONAL 仅支持 TOKEN）。
-- ---------------------------------------------------------------------------
INSERT INTO sgw_auth_policy (policy_code, policy_name, description, access_mode, credential_requirement,
                             allowed_client_types, required_scopes, required_permissions, enabled,
                             row_version, row_valid, create_by)
SELECT 'sgw-mobile-optional', '手机端可选认证',
       'EDD-SGW-DSN-CR-007：服务页移动接口匿名可读/登录个性化；带令牌必须验签成功，失败 401 不降级；不声明 scope 与权限点',
       'OPTIONAL', 'TOKEN', 'MOBILE', NULL, NULL, 1, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_auth_policy WHERE policy_code = 'sgw-mobile-optional');

-- ---------------------------------------------------------------------------
-- R29 服务页移动路由（MKT-CMS，OPTIONAL）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-service-v1', '手机服务页',
       'EDD-SGW-DSN-CR-007：/api/mobile/service/v1/** → mkt-cms；定向上下文由 mkt-cms 求值',
       270, 1,
       '{"paths":["/api/mobile/service/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-cms', 'MOBILE',
       NULL, 'sgw-mobile-optional', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-service-v1');
