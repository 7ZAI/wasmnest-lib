//! 授权策略与授权记录的宿主真源（授权策略增强后）
//!
//! 两张宿主主库表（`plugin_auth_policies` / `plugin_auth_records`，DDL 见
//! `src-tauri/src/db/schema.sql`——SQLite 能力域 crate 撤销后引擎面与
//! 本模块同在宿主内）承载两件不同的事：
//!
//! - **授权策略**：每个 (wasm 应用, 受管资源) 至多一条，回答「遇到授权记录未覆盖的
//!   目标时，要不要问用户」——三档 `always_ask` / `default` / `always_allow`；
//!   缺行 = `default`。策略只决定**是否询问**：不放宽 manifest 声明门、SSRF 防护、
//!   路径规范化、配额与属主隔离这些硬闸门。
//! - **授权记录**：每个 (应用, 资源, 目标) 至多一条，落账「某目标被允许 / 被拒绝」
//!   的运行期事实。文件侧 target = 规范路径前缀 + 生效操作集（`ops`），网络侧
//!   target = 归一化 origin（query / fragment 绝不入库，凭据红线）。
//!
//! ## 归属
//!
//! 授权策略与记录是**安全闸门的配给账**，不是产品事实：任意第三方插件可按同一
//! 形状复用（「某事要不要问用户」+「问过的结果」），宿主在此只做引擎簿记与读模型
//! 投影，不含业务编排、不解释产品事件、不替插件决定业务策略。
//!
//! ## 范围
//!
//! 本模块提供真源读面与读模型装配（`plugin_auth_overview` 命令的数据源）；
//! 判定管线接入（策略求值 / 记录匹配 / 落账）在 `fs_auth` /
//! host-http 侧完成（出站闸门的宿主 adapter 在 `src-tauri/src/plugin/http.rs`）。
//! 写入面（[`AuthPolicyStore::grant`] /
//! [`AuthPolicyStore::deny`] / [`AuthPolicyStore::revoke`] /
//! [`AuthPolicyStore::remove_deny`]）与判定面同处一个模块——落账与判定
//! 共用同一组库值常量（[`AUTH_EFFECT_ALLOW`] / [`AUTH_EFFECT_DENY`] /
//! [`AuthRecordSource`]），两边各拼一套字符串必然漂移。此后档位也有写入面
//! （[`AuthPolicyStore::set_strategy`]，设置页策略控件的数据源）；档位到动作的
//! 求值不在这里，在 `super::strategy`（fs / network 共用同一处顺序裁决）。

use crate::db::Database;
use crate::error::DbResultExt;
use crate::monitor::MetricsRegistry;
use crate::security::fs_auth::FirstPartyDirEntry;
use std::sync::{Arc, RwLock};
// db 锁形态统一为 std Mutex（单形态收口，与 storage.rs 同款裁决）：
// 锁获取行统一为同步锁 + 短临界区（auth_policy 内无跨 await 持有的锁——
// guard 非 Send，编译器强制）；`.await` 形态随 tokio 锁一并退役。
use std::sync::Mutex;

/// 每 (应用, 资源) 的授权记录条数上限
///
/// 文件侧若无封顶，遍历型插件会把碰过的每个目标累积成无界增长的表（网络侧 origin
/// 数量天然有限，但共用同一条上限）。超出即**丢弃新记录**并在 core-monitor 计数——
/// 丢弃只影响「留痕」，放行判定仍然照常（`always_allow` 的语义是「不问」，不是
/// 「留不下痕就不放行」）。
pub const AUTH_RECORDS_CAP: usize = 500;

/// 落账结果（`grant` 的返回；调用方按它决定要不要留痕）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOutcome {
    /// 已落账（新建一行，或并入既有 allow 行的操作集）
    Stored,
    /// 该 (应用, 资源) 已达 [`AUTH_RECORDS_CAP`]：本次**丢弃**，core-monitor 已计数
    DroppedByCap,
}

/// 受管资源类别（策略与记录都按它分区；本期 fs / network 两类）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResource {
    /// 文件系统访问（fs:read / fs:write 判定链）
    Fs,
    /// 网络出站请求（host-http `fetch`；入站方向不在范围）
    Network,
}

impl AuthResource {
    /// 全部受管资源（读模型按此顺序补齐策略，缺行也补齐——顺序即界面顺序）
    pub const ALL: [AuthResource; 2] = [AuthResource::Fs, AuthResource::Network];

    /// 库值与 wire 值（`plugin_auth_policies.resource` / `plugin_auth_records.resource`）
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Network => "network",
        }
    }

    /// 解析 wire 值；未知值返回 `None`（调用方显性报错——不猜资源类别，
    /// 猜错的代价是写到另一个资源的记录里）
    ///
    /// 非 `const fn`：`str` 比较在常量上下文里尚不可用（rustc E0658）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "fs" => Some(Self::Fs),
            "network" => Some(Self::Network),
            _ => None,
        }
    }
}

/// 授权策略档位
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStrategy {
    /// 总是询问：跳过全部 allow 记录，每次判定都问（deny 记录仍优先）
    AlwaysAsk,
    /// 默认：记录命中即放行，未命中才问
    Default,
    /// 始终允许：不问直接放行，并以 `source='always_allow'` 落账（免询问也留痕）
    AlwaysAllow,
}

impl AuthStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysAsk => "always_ask",
            Self::Default => "default",
            Self::AlwaysAllow => "always_allow",
        }
    }

    /// 解析 wire 值；未知值返回 `None`（**写入面**用显性报错，不猜档位）
    ///
    /// 与读面 [`AuthStrategy::parse`] 的兜底方向相反，理由在「写」这件事上：
    /// `always_allow` 手误成 `always_allowed` 若被判成默认档存下去，用户看到的
    /// 是「设置成功」而实际档位没生效——策略界面骗人比报错严重得多。
    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw {
            "always_ask" => Some(Self::AlwaysAsk),
            "default" => Some(Self::Default),
            "always_allow" => Some(Self::AlwaysAllow),
            _ => None,
        }
    }

    /// 解析库值：**未知值一律回落 [`AuthStrategy::Default`]**
    ///
    /// fail-safe 方向的单点：不认识的档位绝不能等价于「免询问自动放行」，
    /// 也不能等价于「跳过记录」——两者都比默认档更宽松。取值词汇表只有
    /// [`AuthStrategy::parse_wire`] 一处，两处各拼一套必然漂移。
    pub fn parse(raw: &str) -> Self {
        Self::parse_wire(raw).unwrap_or(Self::Default)
    }
}

/// 授权记录来源（写入口径的单点：来源取值只在这里拼）
///
/// 与库值一一对应（`plugin_auth_records.source`），语义见
/// - [`User`](Self::User)：用户在弹窗里确认并「记住」；
/// - [`AlwaysAllow`](Self::AlwaysAllow)：`always_allow` 档免询问自动放行（界面标「未经确认」）；
/// - [`Service`](Self::Service)：**随包服务型插件**的声明路径免询问放行（issue #6 D4；
///   与 `AlwaysAllow` 的区别是判据来自加载来源 + 角色，不是用户配的策略档，界面需能区分）；
/// - [`Legacy`](Self::Legacy)：旧版遗留记录（`fs_granted_paths` 首次迁入新表时的来源位，本期只读不做迁移）；
/// - [`UserDeny`](Self::UserDeny)：用户显式拒绝（弹窗「以后都拒绝」或管理界面撤销）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRecordSource {
    User,
    AlwaysAllow,
    Service,
    Legacy,
    UserDeny,
}

impl AuthRecordSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::AlwaysAllow => "always_allow",
            Self::Service => "service",
            Self::Legacy => "legacy",
            Self::UserDeny => "user_deny",
        }
    }
}

/// 记录效果取值（库值单点）
pub const AUTH_EFFECT_ALLOW: &str = "allow";
/// 记录效果：硬拒绝（deny 优先于一切放行路径）
pub const AUTH_EFFECT_DENY: &str = "deny";

/// 判定用的轻量记录行：只含匹配所需字段
///
/// 前缀 / 段边界匹配留在调用侧做——SQL 里做不了 `Path` 组件语义（`.wasmnest` 与
/// `.wasmnest-other` 必须分开），且 fs 侧同一形状将来网络侧要按 origin 段边界复用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRecordMatch {
    /// 记录目标（fs: 规范路径；network: 归一化 origin，可带 path 前缀）
    pub target: String,
    /// `allow` | `deny`
    pub effect: String,
    /// fs: 生效操作集；network 恒空
    pub ops: Vec<String>,
    /// network: target 是否按 path 前缀匹配（fs 恒 false）
    ///
    /// 必须带进判定面：网络侧「整站放行」与「只放行 `/v1` 前缀」是两种授权，
    /// 判定时不看这个标记就会把收紧的授权当整站放行。
    pub prefix_match: bool,
}

/// 一条授权记录（与 `plugin_auth_records` 列一一对应的读模型投影）
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthRecord {
    pub id: i64,
    pub plugin_id: String,
    /// `fs` | `network`
    pub resource: String,
    /// fs: 规范路径前缀；network: `scheme://host:port[/path-prefix]`
    pub target: String,
    /// `allow` | `deny`
    pub effect: String,
    /// fs: `["read"]` / `["read","write"]`；network 恒空
    pub ops: Vec<String>,
    /// network: target 是否按 path 前缀匹配；fs 恒 false
    pub prefix_match: bool,
    /// `user` | `always_allow` | `legacy` | `user_deny`
    pub source: String,
    /// unix 毫秒
    pub created_at: i64,
}

/// 某资源上的策略取值（读模型里策略字段固定两条，缺行也补齐）
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceStrategy {
    pub resource: String,
    pub strategy: String,
}

/// 单个应用的授权读模型
///
/// 设置页「应用授权」总览与应用详情页「授权记录」区块共用同一份数据，
/// 各写一套查询会立刻漂移（两页对同一目标给出不同策略/记录）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginAuthOverview {
    pub plugin_id: String,
    /// 应用显示名（来自 manifest，宿主不另立命名）
    pub name: String,
    /// 两类受管资源的策略，顺序 = [`AuthResource::ALL`]
    pub strategies: Vec<ResourceStrategy>,
    /// 该应用全部授权记录（allow 与 deny 都在；按资源 + 创建时间稳定排序）
    pub records: Vec<AuthRecord>,
    /// 该应用的第一方免询问项（只读展示；撤销在 08 票接 deny 记录）
    pub first_party_dirs: Vec<FirstPartyDirEntry>,
}

/// 授权策略与记录真源
///
/// 与 `PluginStorage` 同一形态：持 `Arc<Mutex<Database>>`，每次调用短暂持锁做
/// 只读查询。判定路径（02–06 票）会在这里加查询方法；本票只有读模型装配。
pub struct AuthPolicyStore {
    db: Arc<Mutex<Database>>,
    /// core-monitor 句柄（记录容量丢弃计数；两阶段注入，见 [`Self::set_monitor`]）
    ///
    /// `Option` + 内部可变：core-monitor 生于 `WasmRuntime`，晚于校验器构造
    /// （与 `SecurityFramework::set_monitor` / `MessageBus::set_monitor` 同一形态）。
    /// 未注入时计数只丢失可观测性，判定行为一字不变。
    monitor: RwLock<Option<Arc<MetricsRegistry>>>,
}

impl AuthPolicyStore {
    pub fn new(db: Arc<Mutex<Database>>) -> Self {
        Self {
            db,
            monitor: RwLock::new(None),
        }
    }

    /// 注入 core-monitor 句柄（两阶段初始化；重复注入覆盖）
    pub fn set_monitor(&self, monitor: Arc<MetricsRegistry>) {
        *self
            .monitor
            .write()
            .expect("auth policy monitor lock poisoned") = Some(monitor);
    }

    /// 装配单应用读模型
    ///
    /// `plugin_id` 未知（无策略、无记录）不是错误：返回空记录 + 全 `default` 策略，
    /// 使设置页总览在「刚装完还没发生过任何授权」的应用上照常渲染。
    ///
    /// `first_party_dirs`：第一方免弹窗项只读投影（**产品清单出厂 lib，
    /// 读模型数据经 `FsAuthChecker::first_party_trusted_dirs()` 取——本存储不持有
    /// 清单）；空投影 = 无免弹窗可见项。
    pub async fn overview(
        &self,
        plugin_id: &str,
        name: &str,
        first_party_dirs: Vec<FirstPartyDirEntry>,
    ) -> crate::Result<PluginAuthOverview> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let strategies = load_strategies(db.conn(), plugin_id)?;
        let records = load_records(db.conn(), plugin_id)?;
        let first_party_dirs = first_party_dirs
            .into_iter()
            .filter(|entry| entry.plugin_id == plugin_id)
            .collect();
        Ok(PluginAuthOverview {
            plugin_id: plugin_id.to_string(),
            name: name.to_string(),
            strategies,
            records,
            first_party_dirs,
        })
    }

    /// 判定期读策略档位（档位求值的输入）
    ///
    /// **实时读取**、不缓存、不做激活期快照：否则「已改成总是询问」却仍有
    /// 缓存判定在放行，策略语义就是骗人的。缺行 / 非法值都回落默认档
    /// （fail-safe 方向见 [`AuthStrategy::parse`]）。
    pub async fn strategy(
        &self,
        plugin_id: &str,
        resource: AuthResource,
    ) -> crate::Result<AuthStrategy> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let raw = db.conn().query_row(
            "SELECT strategy FROM plugin_auth_policies WHERE plugin_id = ?1 AND resource = ?2",
            rusqlite::params![plugin_id, resource.as_str()],
            |row| row.get::<_, String>(0),
        );
        match raw {
            Ok(value) => Ok(AuthStrategy::parse(&value)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(AuthStrategy::Default),
            Err(e) => Err(crate::AppError::Database(e.to_string())),
        }
    }

    // ==================== 判定链读面（fs / network 判定侧自行做目标匹配） ====================

    /// 加载某应用在某资源上的全部记录（allow 与 deny 都在）
    ///
    /// 判定链每次判定实时读取、不缓存（缓存会让「已改成总是询问却仍在放行」
    /// 这类漂移无法解释）。每 (应用, 资源) 记录数有上限，单次加载是小的。
    pub async fn records_for_match(
        &self,
        plugin_id: &str,
        resource: AuthResource,
    ) -> crate::Result<Vec<AuthRecordMatch>> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, target, effect, ops, prefix_match FROM plugin_auth_records \
             WHERE plugin_id = ?1 AND resource = ?2 ORDER BY effect, target",
            )
            .db()?;
        let rows = stmt
            .query_map(rusqlite::params![plugin_id, resource.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .db()?;
        let mut out = Vec::new();
        for row in rows {
            let (id, target, effect, ops, prefix_match) = row.db()?;
            out.push(AuthRecordMatch {
                target,
                effect,
                ops: parse_ops(&ops, plugin_id, id)?,
                prefix_match: prefix_match != 0,
            });
        }
        Ok(out)
    }

    // ==================== 写面（策略档位 / 落账 / 撤销） ====================

    /// 写策略档位（设置页策略控件的唯一写入口；三档）
    ///
    /// upsert：每个 (应用, 资源) 至多一行（主键即该二元组），重复设置不堆行。
    /// 档位取值由调用方用 [`AuthStrategy::parse_wire`] 解析后传入——未知值不得
    /// 走到这里（写面不猜档位，见该方法的文档）。
    pub async fn set_strategy(
        &self,
        plugin_id: &str,
        resource: AuthResource,
        strategy: AuthStrategy,
    ) -> crate::Result<()> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let now = chrono::Utc::now().timestamp_millis();
        db.conn()
            .execute(
                "INSERT INTO plugin_auth_policies (plugin_id, resource, strategy, updated_at) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(plugin_id, resource) DO UPDATE SET strategy = ?3, updated_at = ?4",
                rusqlite::params![plugin_id, resource.as_str(), strategy.as_str(), now],
            )
            .db()?;
        Ok(())
    }

    /// 落账一条 allow 记录（新记录一律进本表，`fs_granted_paths` 不再被写入）
    ///
    /// 每个 (应用, 资源, 目标) 至多一行：命中既有行时**操作集取并集**（先授权读、
    /// 后授权写 ⇒ 一行 `["read","write"]`），来源保留用户确认——`user` 是比免询问
    /// 自动放行更强的来源，界面按它决定是否标「未经确认」。
    ///
    /// 目标上若残留 deny 行这里**不清理**：deny 优先于一切放行路径，
    /// 用户要恢复访问得先在界面移除该 deny 记录（另一种出口）。
    ///
    /// **容量上限**：新建行前先数该 (应用, 资源) 的现有记录，达到
    /// [`AUTH_RECORDS_CAP`] 即丢弃本次落账（返回 [`GrantOutcome::DroppedByCap`] +
    /// core-monitor 计数）。既有目标的并入**不受上限影响**：它不新增行，丢的会是
    /// 「用户已授权过的那一条」的增量信息。上限只拦新目标，正是为了拦住无界增长的那一半。
    pub async fn grant(
        &self,
        plugin_id: &str,
        resource: AuthResource,
        target: &str,
        ops: &[String],
        source: AuthRecordSource,
    ) -> crate::Result<GrantOutcome> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let conn = db.conn();
        let now = chrono::Utc::now().timestamp_millis();
        let existing = conn.query_row(
            "SELECT id, ops, source FROM plugin_auth_records \
             WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
            rusqlite::params![plugin_id, resource.as_str(), target, AUTH_EFFECT_ALLOW],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        );
        match existing {
            Ok((id, raw_ops, existing_source)) => {
                let mut merged = parse_ops(&raw_ops, plugin_id, id)?;
                for op in ops {
                    if !merged.iter().any(|known| known == op) {
                        merged.push(op.clone());
                    }
                }
                let next_source = if existing_source == AuthRecordSource::User.as_str() {
                    existing_source
                } else {
                    source.as_str().to_string()
                };
                conn.execute(
                    "UPDATE plugin_auth_records SET ops = ?1, source = ?2, created_at = ?3 \
                     WHERE id = ?4",
                    rusqlite::params![serde_json::to_string(&merged)?, next_source, now, id],
                )
                .db()?;
                Ok(GrantOutcome::Stored)
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                let stored: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM plugin_auth_records WHERE plugin_id = ?1 AND resource = ?2",
                    rusqlite::params![plugin_id, resource.as_str()],
                    |row| row.get(0),
                ).db()?;
                if stored as usize >= AUTH_RECORDS_CAP {
                    if let Some(monitor) = self
                        .monitor
                        .read()
                        .expect("auth policy monitor lock poisoned")
                        .as_ref()
                    {
                        monitor.plugin(plugin_id).record_authz_record_dropped();
                    }
                    tracing::warn!(
                        plugin_id = %plugin_id,
                        resource = resource.as_str(),
                        cap = AUTH_RECORDS_CAP,
                        target = %target,
                        source = source.as_str(),
                        "auth_policy: 授权记录已达容量上限，本次落账丢弃（core-monitor 已计数）"
                    );
                    return Ok(GrantOutcome::DroppedByCap);
                }
                conn.execute(
                    "INSERT INTO plugin_auth_records \
                     (plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)",
                    rusqlite::params![
                        plugin_id,
                        resource.as_str(),
                        target,
                        AUTH_EFFECT_ALLOW,
                        serde_json::to_string(ops)?,
                        source.as_str(),
                        now
                    ],
                )
                .db()?;
                Ok(GrantOutcome::Stored)
            }
            Err(e) => Err(crate::AppError::Database(e.to_string())),
        }
    }

    /// 落账一条 deny 记录（用户显式拒绝：弹窗「以后都拒绝」或管理界面撤销）
    ///
    /// 幂等：同目标已有 deny 行则只刷新时间戳，不堆重复行。
    pub async fn deny(
        &self,
        plugin_id: &str,
        resource: AuthResource,
        target: &str,
        source: AuthRecordSource,
    ) -> crate::Result<()> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let conn = db.conn();
        let now = chrono::Utc::now().timestamp_millis();
        let updated = conn
            .execute(
                "UPDATE plugin_auth_records SET source = ?1, created_at = ?2 \
             WHERE plugin_id = ?3 AND resource = ?4 AND target = ?5 AND effect = ?6",
                rusqlite::params![
                    source.as_str(),
                    now,
                    plugin_id,
                    resource.as_str(),
                    target,
                    AUTH_EFFECT_DENY
                ],
            )
            .db()?;
        if updated == 0 {
            conn.execute(
                "INSERT INTO plugin_auth_records \
                 (plugin_id, resource, target, effect, ops, prefix_match, source, created_at) \
                 VALUES (?1, ?2, ?3, ?4, '[]', 0, ?5, ?6)",
                rusqlite::params![
                    plugin_id,
                    resource.as_str(),
                    target,
                    AUTH_EFFECT_DENY,
                    source.as_str(),
                    now
                ],
            )
            .db()?;
        }
        Ok(())
    }

    /// 撤销：删除该目标的 allow 记录 + 落一条 deny 记录
    ///
    /// 返回被删除的 allow 行数（0 表示该目标本来就没有 allow——界面按此判断是否需要刷新）。
    ///
    /// target 支持 `~/` 前缀（仅文件资源）：第一方免询问项（home 形态）撤销时前端
    /// 拿不到 `$HOME`，传 `~/<rel>` 由这里展开成绝对路径再落账——判定链
    /// （`fs_auth::record_signals`）只认规范化绝对路径，不展开直接落账的 `~/` 目标
    /// 永远匹配不上（静默撤销无效）；home 不可得时显性报错、不落账（fail-visible）。
    pub async fn revoke(
        &self,
        plugin_id: &str,
        resource: AuthResource,
        target: &str,
    ) -> crate::Result<usize> {
        let target = resolve_revoke_target(resource, target)?;
        let removed = {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.conn()
                .execute(
                    "DELETE FROM plugin_auth_records \
                 WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
                    rusqlite::params![plugin_id, resource.as_str(), target, AUTH_EFFECT_ALLOW],
                )
                .db()?
        };
        self.deny(plugin_id, resource, &target, AuthRecordSource::UserDeny)
            .await?;
        Ok(removed)
    }

    /// 移除该目标的 deny 记录（界面「硬拒绝」分区自行移除，恢复出口）
    ///
    /// 只删 deny 行，不动同目标的 allow 行。返回删除行数（0 = 本就没有 deny）。
    pub async fn remove_deny(
        &self,
        plugin_id: &str,
        resource: AuthResource,
        target: &str,
    ) -> crate::Result<usize> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let removed = db
            .conn()
            .execute(
                "DELETE FROM plugin_auth_records \
             WHERE plugin_id = ?1 AND resource = ?2 AND target = ?3 AND effect = ?4",
                rusqlite::params![plugin_id, resource.as_str(), target, AUTH_EFFECT_DENY],
            )
            .db()?;
        Ok(removed)
    }

    /// 清空某应用的授权策略与授权记录（**卸载**清空面）
    ///
    /// 卸载清空、重装即全新授权（与内容哈希钉扎同调：重装 = 一次新审批）。
    /// **停用不清**（见 `deactivate_preserves_*` 的锁）：停用是运行期开关，用户停了
    /// 又开是常事，连带把他授权过的目录一起清掉等于让「停用」变成不可逆操作——
    /// 这两件事容易被后人「顺手统一」，所以各有各的落点与锁。
    ///
    /// 返回被清掉的 (记录数, 策略数)，供调用方记日志：清零无声意味着「重装后授权
    /// 记录凭空消失」这类问题无从追查（真源侧动作要留痕）。
    pub async fn purge_plugin(&self, plugin_id: &str) -> crate::Result<(usize, usize)> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let conn = db.conn();
        let records = conn
            .execute(
                "DELETE FROM plugin_auth_records WHERE plugin_id = ?1",
                rusqlite::params![plugin_id],
            )
            .db()?;
        let policies = conn
            .execute(
                "DELETE FROM plugin_auth_policies WHERE plugin_id = ?1",
                rusqlite::params![plugin_id],
            )
            .db()?;
        tracing::info!(
            plugin_id = %plugin_id,
            records = records,
            policies = policies,
            "auth_policy: 卸载清空授权记录与策略"
        );
        Ok((records, policies))
    }
}

/// 撤销目标的 `~/` 展开（仅文件资源）：第一方 home 形态免询问项撤销用
///
/// 前端拿不到 `$HOME`，撤销内置免询问项（如 `~/.agents`）时传 `~/<rel>`；这里展开成
/// 绝对路径后再走落账，否则判定链（`record_signals` 的 `strip_prefix`）永远匹配不上
/// 相对形态的 `~/` 字符串——撤销按钮点了等于没点（静默降级，明令禁止）。
///
/// - 非文件资源：原样返回（network target 是归一化 origin，无 `~/` 语义）
/// - 文件资源且无 `~/` 前缀：原样返回（授权记录 target 本身是规范路径）
/// - 文件资源且 `~/` 前缀：展开为 home 绝对路径；home 不可得时显性报错、不落账
fn resolve_revoke_target(resource: AuthResource, target: &str) -> crate::Result<String> {
    if resource != AuthResource::Fs || !target.starts_with("~/") {
        return Ok(target.to_string());
    }
    let Some(home) = dirs::home_dir() else {
        return Err(crate::AppError::InvalidInput(format!(
            "无法解析家目录目标 '{target}'（home_dir 不可用）"
        )));
    };
    let expanded = home.join(&target[2..]);
    tracing::debug!(target = %target, expanded = %expanded.display(), "auth_policy: ~/ target expanded for revoke");
    Ok(expanded.to_string_lossy().into_owned())
}

/// 解析 `ops` 列（JSON 数组文本）
///
/// 解析失败即报错、不降级成空数组：空 ops 在判定里等于「该子树不含任何操作」
/// = 一条有效拒绝，静默降级会把脏数据伪装成用户的拒绝决定。错误带应用与记录行
/// 上下文，否则脏数据只能靠人肉翻库定位。
fn parse_ops(raw: &str, plugin_id: &str, record_id: i64) -> crate::Result<Vec<String>> {
    serde_json::from_str(raw).map_err(|e| {
        crate::AppError::Internal(format!(
            "授权记录 ops 列不是合法 JSON 数组（plugin_id={plugin_id}, record_id={record_id}）: {e}"
        ))
    })
}

/// 读某应用两类资源的策略：缺行 / 非法值都回落 `default`（见 [`AuthStrategy::parse`]）
fn load_strategies(
    conn: &rusqlite::Connection,
    plugin_id: &str,
) -> crate::Result<Vec<ResourceStrategy>> {
    let mut out = Vec::with_capacity(AuthResource::ALL.len());
    for resource in AuthResource::ALL {
        let raw = conn.query_row(
            "SELECT strategy FROM plugin_auth_policies WHERE plugin_id = ?1 AND resource = ?2",
            rusqlite::params![plugin_id, resource.as_str()],
            |row| row.get::<_, String>(0),
        );
        let strategy = match raw {
            Ok(value) => AuthStrategy::parse(&value),
            Err(rusqlite::Error::QueryReturnedNoRows) => AuthStrategy::Default,
            Err(e) => return Err(crate::AppError::Database(e.to_string())),
        };
        out.push(ResourceStrategy {
            resource: resource.as_str().to_string(),
            strategy: strategy.as_str().to_string(),
        });
    }
    Ok(out)
}

/// 读某应用全部授权记录（allow + deny）
///
/// 排序 `(resource, created_at, id)`：资源分区稳定、同批落账按落账顺序，
/// 界面直接渲染即可（不再依赖前端二次排序）。
fn load_records(conn: &rusqlite::Connection, plugin_id: &str) -> crate::Result<Vec<AuthRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, plugin_id, resource, target, effect, ops, prefix_match, source, created_at \
         FROM plugin_auth_records WHERE plugin_id = ?1 \
         ORDER BY resource, created_at, id",
    ).db()?;
    let rows = stmt
        .query_map(rusqlite::params![plugin_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
            ))
        })
        .db()?;

    let mut out = Vec::new();
    for row in rows {
        let (id, plugin_id, resource, target, effect, ops, prefix_match, source, created_at) =
            row.db()?;
        let ops = parse_ops(&ops, &plugin_id, id)?;
        out.push(AuthRecord {
            id,
            plugin_id,
            resource,
            target,
            effect,
            ops,
            prefix_match: prefix_match != 0,
            source,
            created_at,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
