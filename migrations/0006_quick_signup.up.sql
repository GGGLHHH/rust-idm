-- 一键生成的账号:账号名和密码都是替用户随机生成的。记下来才能提醒他设自己的密码、允许他免费改几次账号名。
-- 老账号分不清是不是一键生成的,一律当自己设的(默认 false)。无 schema 前缀:同 0001-0005。
alter table users add column quick_signup boolean not null default false;
alter table users add column username_changes integer not null default 0;     -- 一键生成的账号改过几次账号名

-- 现在这份密码是自动生成的,还没换成自己的(换掉就置 false)
alter table user_password add column generated boolean not null default false;
