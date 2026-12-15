-- users.phone:手机号登录。存 E.164(`+` 加国家码和号码,如 +8613800000000),格式由 idm 服务校验后写入。
-- 可空:用户名 / 邮箱注册的账号没有手机号。手机号注册的账号不建 user_password 行(无密码),之后可补设初始密码。
-- 无 schema 前缀:同 0001-0004,靠 idm role 的 search_path=idm 落位。
alter table users add column phone text;                   -- 可选手机号(E.164);有则唯一、可登录

-- phone 唯一:仅对有值的存活行(软删后可复用,同 users_email_alive_uidx)
create unique index users_phone_alive_uidx on users (phone)
    where phone is not null and deleted_at is null;
