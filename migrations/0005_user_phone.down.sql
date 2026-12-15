-- 回滚只删列和索引:手机号注册、还没设密码的账号留着,但回到 0004 后没有任何登录方式(没有 user_password 行)。
drop index if exists users_phone_alive_uidx;
alter table users drop column if exists phone;
