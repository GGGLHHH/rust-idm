alter table user_password drop column if exists generated;
alter table users drop column if exists username_changes;
alter table users drop column if exists quick_signup;
