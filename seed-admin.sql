CREATE TABLE IF NOT EXISTS credentials (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(10) NOT NULL,
    active BOOLEAN NOT NULL
);

INSERT INTO credentials (id, username, password_hash, role, active)
VALUES (
           1,
           'admin',
           '$2a$10$IeOlp38uW27ntH9TBhffEOUVYzSshbuqJvR29Wz3TzY2r85rc66cK',
           'ADMIN',
           true
       )
    ON CONFLICT(id) DO NOTHING;