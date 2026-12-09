-- MySQL dump 10.13  Host: db.internal.example    Database: shop
INSERT INTO customers (id, name, email, phone, last_ip, notes) VALUES
(1,'Ann Smith','ann.smith@example.com','+44 20 7946 0133','198.51.100.23','VIP; prefers email'),
(2,'Bob O\'Neil','bob.oneil@example.org','+1 212 555 0187','203.0.113.5','{\"card\":\"5555 5555 5555 4444\",\"dob\":\"1979-11-02\"}');
INSERT INTO sessions (id, data, callback) VALUES
('9f2c','{\"ua\":\"Mozilla/5.0\",\"email\":\"carol@example.net\"}','https://app.example/cb?user=carol%40example.net');
UPDATE accounts SET iban = 'DE89 3704 0044 0532 0130 00' WHERE owner = 'dave@example.org'; -- moved by erin@example.com
