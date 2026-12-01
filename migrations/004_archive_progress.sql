-- Archives built before progress was recorded are complete.
ALTER TABLE archives ADD COLUMN progress_percent SMALLINT NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100);
UPDATE archives SET progress_percent=100 WHERE state IN ('ready','partial','expired');
CREATE OR REPLACE VIEW api_archives AS SELECT a.id,a.owner_id,a.created_at,
 jsonb_build_object('id',a.id,'backup_id',a.backup_id,'created_at',a.created_at,'state',a.state,'progress_percent',a.progress_percent,'format',a.format,'expires_at',a.expires_at,'sha256',a.sha256,'size_bytes',a.size_bytes,'error',a.error,'deletion_requested_at',a.deletion_requested_at,'deleted_at',a.deleted_at,
 'operation_id',(SELECT o.id FROM operations o WHERE o.archive_id=a.id ORDER BY o.created_at DESC,o.id DESC LIMIT 1)) AS document FROM archives a;
