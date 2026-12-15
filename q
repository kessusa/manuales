SELECT
    count(*) FILTER (WHERE r.file_transfer)                       AS file_transfer,   -- tiene que ser > 0
    count(*) FILTER (WHERE r.file_transfer AND r.external_routed) AS ft_and_routed,   -- tiene que ser 0
    count(*) FILTER (WHERE r.external_vpn)                        AS external_vpn,
    count(*) FILTER (WHERE r.action ILIKE '%encrypt%')            AS encrypt          -- >= external_vpn
FROM pf_rule r
JOIN pf_tag t ON t.tag_id = r.tag_id
WHERE t.region = 'emea' AND r.deleted = false;



WITH base AS (
    SELECT r.*
    FROM pf_rule r
    JOIN pf_tag t ON t.tag_id = r.tag_id
    WHERE t.region = 'emea'
      AND r.deleted = false
      AND t.tag_name LIKE '%DMZI_PRES%'
      AND t.tag_name NOT LIKE '%BASTION%'
),
with_ip AS (
    SELECT b.*
    FROM base b
    WHERE EXISTS (
        SELECT 1
        FROM jsonb_array_elements_text(
            CASE WHEN jsonb_typeof(b.source) = 'array' THEN b.source ELSE jsonb_build_array(b.source) END
            || CASE WHEN jsonb_typeof(b.destination) = 'array' THEN b.destination ELSE jsonb_build_array(b.destination) END
        ) AS ip(txt)
        WHERE split_part(ip.txt, '/', 1) IN (
            '10.243.244.115','10.243.244.176','10.243.244.206','10.243.245.37',
            '10.243.245.144','10.243.245.146','10.243.245.238','10.243.245.239',
            '10.243.245.253','10.243.252.53','10.243.252.58','10.243.253.6',
            '10.243.253.62','155.140.135.61'
        )
    )
),
with_ext AS (
    SELECT w.*
    FROM with_ip w
    WHERE EXISTS (
        SELECT 1
        FROM jsonb_array_elements_text(
            CASE WHEN jsonb_typeof(w.source_names) = 'array' THEN w.source_names ELSE jsonb_build_array(w.source_names) END
            || CASE WHEN jsonb_typeof(w.destination_names) = 'array' THEN w.destination_names ELSE jsonb_build_array(w.destination_names) END
        ) AS n(txt)
        WHERE upper(n.txt) LIKE 'EXT%'
    )
)
SELECT
    (SELECT count(*) FROM base)                           AS step1_dmzi_pres,
    (SELECT count(*) FROM with_ip)                        AS step2_with_ip,
    (SELECT count(*) FROM with_ext)                       AS step3_with_ext,
    (SELECT count(*) FROM with_ext WHERE file_transfer)   AS step4_flag_true;
