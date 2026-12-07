-- V5: 数据面 APP 请求签名凭据要求（EDD-SGW-DSN-CR-005 / EDD-SGW-REQ-CR-005）
-- ===========================================================================
-- 变更内容（DDL）
--   sgw_auth_policy 新增 credential_requirement 列（长度按最长取值 TOKEN_AND_SIGNATURE=19 预留到 32）：
--     TOKEN              仅 CIAM 令牌（默认，存量策略迁移后行为不变）
--     SIGNATURE          仅 AppKey 签名（不注入受信身份头）
--     TOKEN_AND_SIGNATURE AppKey 签名 + CIAM 令牌
--   与 access_mode 同质：单值枚举独立列，支持分页筛选与配置版本字段级 diff。
--   不塞 JSON：现有 allowed_client_types / required_scopes / required_permissions
--   均为独立 VARCHAR 列，仅 traffic/canary 的复杂规则使用 JSON。
--
-- 兼容性
--   NOT NULL DEFAULT 'TOKEN'：存量行自动回填为 TOKEN，升级不改变既有路由行为。
--   未知取值：仓储防御性解析为 null，发布校验返回 SGW-400001，运行期 fail-closed（SGW-403001），
--   绝不默认「仅令牌」或匿名。
--   历史快照（V5 之前发布）不含本字段，反序列化按 TOKEN 处理。
--
-- 回滚方案（MySQL DDL 自动提交，Flyway 无 undo）
--   1. 先停用/回退所有 SIGNATURE、TOKEN_AND_SIGNATURE 策略并发布一次，避免运行期依赖该列；
--   2. 备份非默认值：SELECT policy_code, credential_requirement FROM sgw_auth_policy
--        WHERE credential_requirement <> 'TOKEN';
--   3. ALTER TABLE `sgw_auth_policy` DROP COLUMN `credential_requirement`;
--   4. 回退 SGW / MPT / MPT-UI 镜像（与快照一起回退，禁止只回退代码）。
-- ===========================================================================

ALTER TABLE `sgw_auth_policy`
    ADD COLUMN `credential_requirement` VARCHAR(32) NOT NULL DEFAULT 'TOKEN'
        COMMENT '凭据要求：TOKEN、SIGNATURE、TOKEN_AND_SIGNATURE（默认 TOKEN 向后兼容）'
        AFTER `access_mode`;
