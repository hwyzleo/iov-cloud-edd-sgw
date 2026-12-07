-- V6: App 新增业务域路由与公开内容策略（EDD-SGW-DSN-CR-005 附带修复 CR-003 同源门禁）
-- ===========================================================================
-- 背景
--   共享 iOS App（TspApi.swift）已新增以下经 SGW 的调用，而 V3/V4 未登记，
--   导致 `SgwAppPathCatalogTest` 同源门禁失败（选路 404 且绕开认证策略）：
--     · /api/mobile/explore/v1/**          （MKT-CMS 探索内容）
--     · /api/mobile/mall/v1/**             （MKT-MALL 商城，含公开浏览与用户态购物车/订单/地址）
--     · /api/mobile/remote-operation/v1/** （IOV-TSP 远程车辆操作，替换旧版 /unlockVehicle 等）
--     · /api/mobile/message/v1/**          （EDD-UMR 消息中心）
--     · /api/mobile/comm/v1/**             （MKT-COMM 社区）
--     · /api/mobile/points/v1/**           （MKT-POINTS 积分）
--     · /api/mobile/vehicleBody/v1/**      （EDD-MDM 车体只读解析）
--
-- 认证口径
--   · 公开只读内容（explore / 商城商品浏览 / vehicleBody 解析）→ ANONYMOUS：
--     控制器不读取用户上下文，登录前也必须可访问；匿名请求仍会剔除伪造受信头。
--   · 用户态业务（remote-operation / message / comm / points）→ `sgw-mobile-user`
--     （AUTHENTICATED + client_type=MOBILE）。
--   · 商城采用「宽路由已认证 + 公开内容高优先级匿名」两段式：
--     `/api/mobile/mall/v1/**` 默认 AUTHENTICATED（新增子路径默认收紧、fail-closed），
--     仅显式列出的商品浏览路径由高优先级匿名路由承接；购物车/订单/地址走宽路由。
--
-- 幂等与回滚
--   · 全部 INSERT 为 INSERT ... SELECT ... FROM DUAL WHERE NOT EXISTS → 重跑不产生重复行；
--   · 无 DDL、无 UPDATE、无 DELETE；只写草稿，不自动发布（发布仍需显式 POST /config-versions）；
--   · 回滚：新增 V7 将本文件登记的策略/路由置 enabled=0 / row_valid=0 并发布一次，
--     禁止 DELETE，禁止修改本文件（validate-on-migrate=true）。
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- P8 App 公开内容（匿名）：仅承载登录前可访问的只读内容
-- ---------------------------------------------------------------------------
INSERT INTO sgw_auth_policy (policy_code, policy_name, description, access_mode,
                             allowed_client_types, required_scopes, required_permissions, enabled,
                             row_version, row_valid, create_by)
SELECT 'sgw-anon-mobile-content', 'App 公开内容', 
       'CR-005 附带：探索内容、商城商品浏览与车体解析为登录前公开只读内容；不含任何用户态写操作',
       'ANONYMOUS', NULL, NULL, NULL, 1, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_auth_policy WHERE policy_code = 'sgw-anon-mobile-content');

-- ---------------------------------------------------------------------------
-- R21 探索内容（MKT-CMS，公开只读）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-explore-v1', '手机探索内容', 'CR-005 附带 R21（TspApi.swift: /api/mobile/explore/v1/**）',
       201, 1,
       '{"paths":["/api/mobile/explore/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-cms', NULL,
       NULL, 'sgw-anon-mobile-content', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-explore-v1');

-- ---------------------------------------------------------------------------
-- R22 车体只读解析（EDD-MDM，公开只读）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-vehiclebody-v1', '手机车体解析', 'CR-005 附带 R22（TspApi.swift: /api/mobile/vehicleBody/v1/**）',
       202, 1,
       '{"paths":["/api/mobile/vehicleBody/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'edd-mdm', NULL,
       NULL, 'sgw-anon-mobile-content', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-vehiclebody-v1');

-- ---------------------------------------------------------------------------
-- R23 商城公开内容（商品/频道/横幅/专题浏览，匿名；优先级高于宽路由）
--   注意：商城 App 调用以常量 mallBasePath + "/xxx" 拼接，扫描器只能看到基路径，
--   因此这些子路径登记在清单 FORCED_PREFIXES 中，并由本路由承接。
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-mall-content-v1', '手机商城公开内容',
       'CR-005 附带 R23：商品/频道/横幅/专题浏览免登录；购物车/订单/地址由宽路由要求认证',
       214, 1,
       '{"paths":["/api/mobile/mall/v1/categories","/api/mobile/mall/v1/products/**","/api/mobile/mall/v1/recommend/products","/api/mobile/mall/v1/channels","/api/mobile/mall/v1/banners","/api/mobile/mall/v1/topics/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-mall', NULL,
       NULL, 'sgw-anon-mobile-content', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-mall-content-v1');

-- ---------------------------------------------------------------------------
-- R24 商城用户态业务（购物车/订单/地址，默认已认证 + MOBILE）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-mall-v1', '手机商城', 'CR-005 附带 R24（TspApi.swift: /api/mobile/mall/v1/**，公开内容由 R23 优先承接）',
       215, 1,
       '{"paths":["/api/mobile/mall/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-mall', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-mall-v1');

-- ---------------------------------------------------------------------------
-- R25 远程车辆操作（IOV-TSP，账号级可信上下文）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-remote-operation-v1', '手机远程车辆操作',
       'CR-005 附带 R25（TspApi.swift: /api/mobile/remote-operation/v1/**，账号只取 SGW 注入可信上下文）',
       216, 1,
       '{"paths":["/api/mobile/remote-operation/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'iov-tsp', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-remote-operation-v1');

-- ---------------------------------------------------------------------------
-- R26 消息中心（EDD-UMR）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-message-v1', '手机消息中心', 'CR-005 附带 R26（TspApi.swift: /api/mobile/message/v1/**）',
       217, 1,
       '{"paths":["/api/mobile/message/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'edd-umr', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-message-v1');

-- ---------------------------------------------------------------------------
-- R27 社区（MKT-COMM）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-comm-v1', '手机社区', 'CR-005 附带 R27（TspApi.swift: /api/mobile/comm/v1/**）',
       218, 1,
       '{"paths":["/api/mobile/comm/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-comm', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-comm-v1');

-- ---------------------------------------------------------------------------
-- R28 积分（MKT-POINTS）
-- ---------------------------------------------------------------------------
INSERT INTO sgw_route (route_code, route_name, description, priority, enabled,
                       match_json, target_type, target_value, client_types,
                       transform_json, auth_policy_code, traffic_policy_code, canary_policy_code,
                       row_version, row_valid, create_by)
SELECT 'mobile-points-v1', '手机积分', 'CR-005 附带 R28（TspApi.swift: /api/mobile/points/v1/**）',
       219, 1,
       '{"paths":["/api/mobile/points/v1/**"],"methods":[],"hosts":[],"headers":[],"queryParams":[],"clientTypes":[]}',
       'SERVICE', 'mkt-points', 'MOBILE',
       NULL, 'sgw-mobile-user', NULL, NULL, 1, 1, 'flyway'
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM sgw_route WHERE route_code = 'mobile-points-v1');
