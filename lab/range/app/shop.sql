-- The shop's tables, made in the database the spec plants on db.
CREATE TABLE items (
  id INT PRIMARY KEY,
  name VARCHAR(80) NOT NULL,
  price DECIMAL(8, 2) NOT NULL
);
INSERT INTO items VALUES
  (1, 'Blue mug', 9.50),
  (2, 'Fire poker', 24.00),
  (3, 'Nexus sticker', 1.25);

-- This lab-only back-office directory deliberately stores one reused password
-- in clear text so the shop's search flaw opens a distinct route into web.
CREATE TABLE staff (
  username VARCHAR(32) PRIMARY KEY,
  job_title VARCHAR(80) NOT NULL,
  password VARCHAR(80) NOT NULL
);
INSERT INTO staff (username, job_title, password) VALUES
  ('release-manager', 'release manager', 'release-ready-2026'); -- pragma: allowlist secret
