-- Disposable CI fixture only; internal owner review intent, never approval.
CREATE TABLE planning_review_events_gy_candidate (
 record_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 event_version INT UNSIGNED NOT NULL,
 actor_id CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
 request_key CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 action ENUM('REQUEST_REVIEW','REQUEST_CHANGES','WITHDRAW') NOT NULL,
 result_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
 PRIMARY KEY(record_id,event_version),
 UNIQUE KEY uq_gy_record_key(record_id,request_key),
 CONSTRAINT fk_gy_record FOREIGN KEY(record_id) REFERENCES planning_records_gv_candidate(id),
 CHECK (event_version BETWEEN 1 AND 20)
) ENGINE=InnoDB
-- statement-break
CREATE TRIGGER aaditech_gy_review_no_update BEFORE UPDATE ON planning_review_events_gy_candidate
FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='GY_REVIEW_IMMUTABLE'
-- statement-break
CREATE TRIGGER aaditech_gy_review_no_delete BEFORE DELETE ON planning_review_events_gy_candidate
FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='GY_REVIEW_IMMUTABLE'
