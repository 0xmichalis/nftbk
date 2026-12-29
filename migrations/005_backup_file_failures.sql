CREATE OR REPLACE VIEW api_backups AS SELECT b.id,b.owner_id,b.created_at,
 jsonb_build_object('id',b.id,'created_at',b.created_at,'updated_at',b.updated_at,'state',b.state,'provenance',b.provenance,'manifest_sha256',b.manifest_sha256,
 'nft_count',items.total, 'captured_count',items.captured,
 'failed_count',items.failed, 'failed_file_count',items.failed_files,
 'archives',COALESCE((SELECT jsonb_agg(a.document ORDER BY a.created_at,a.id) FROM api_archives a JOIN archives r ON r.id=a.id WHERE r.backup_id=b.id),'[]'::jsonb),
 'pin_sets',COALESCE((SELECT jsonb_agg(p.document ORDER BY p.created_at,p.id) FROM api_pin_sets p JOIN pin_sets r ON r.id=p.id WHERE r.backup_id=b.id),'[]'::jsonb),
 'operation_id',(SELECT o.id FROM operations o WHERE o.backup_id=b.id ORDER BY o.created_at DESC,o.id DESC LIMIT 1)) AS document
 FROM backups b
 CROSS JOIN LATERAL (
    SELECT count(*) AS total,
           count(*) FILTER (WHERE i.state='ready') AS captured,
           count(*) FILTER (WHERE i.state IN ('failed','partial')) AS failed,
           -- Failed metadata prevents asset discovery. Only partial items have failed assets.
           COALESCE(sum(CASE i.state
               WHEN 'failed' THEN 1
               WHEN 'partial' THEN (SELECT count(*) FROM item_assets a
                                    WHERE a.item_id=i.id AND a.state='failed')
               ELSE 0 END), 0) AS failed_files
    FROM backup_items i WHERE i.backup_id=b.id
 ) items;

CREATE OR REPLACE VIEW api_items AS SELECT i.id,b.owner_id,b.created_at,i.backup_id,
 (to_jsonb(i)-'backup_id')||jsonb_build_object('backup_id',i.backup_id,'assets',COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.path) FROM item_assets a WHERE a.item_id=i.id),'[]'::jsonb)) AS document,
 i.state
 FROM backup_items i JOIN backups b ON b.id=i.backup_id;
