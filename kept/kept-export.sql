-- Generic Kept inventory export. Run via psql -f - with quoted variables.
-- An unknown tag yields no result; an existing empty tag yields an empty items array.
BEGIN TRANSACTION READ ONLY;

WITH selected_items AS (
    SELECT
        t.id,
        t.location_id,
        t.container_id,
        t.name,
        b.name AS brand,
        t.model,
        t.quantity,
        CASE WHEN :'include_notes'::boolean THEN t.notes ELSE NULL END AS notes,
        t.colour,
        t.condition,
        COALESCE(
            NULLIF(BTRIM(ty.name), ''),
            NULLIF(INITCAP(REPLACE(REPLACE(ty.builtin_key, '_', ' '), '-', ' ')), ''),
            NULLIF(BTRIM(source_type.name), ''),
            NULLIF(INITCAP(REPLACE(REPLACE(source_type.builtin_key, '_', ' '), '-', ' ')), ''),
            NULLIF(BTRIM(parent_type.name), ''),
            NULLIF(INITCAP(REPLACE(REPLACE(parent_type.builtin_key, '_', ' '), '-', ' ')), '')
        ) AS item_type,
        COALESCE((
            SELECT json_strip_nulls(json_object_agg(
                mapping.key, t.custom -> mapping.value ORDER BY mapping.ordinality
            ))
            FROM json_each_text(:'fields'::json) WITH ORDINALITY AS mapping(key, value, ordinality)
        ), '{}'::json) AS fields
    FROM things AS t
    LEFT JOIN brands AS b ON b.id = t.brand_id
    LEFT JOIN types AS ty ON ty.id = t.type_id
    LEFT JOIN types AS source_type ON source_type.id = ty.copied_from_id
    LEFT JOIN types AS parent_type ON parent_type.id = ty.parent_id
    WHERE t.deleted_at IS NULL
      AND t.merged_into_id IS NULL
      AND EXISTS (
          SELECT 1
          FROM thing_tags AS tt
          JOIN tags AS tag ON tag.id = tt.tag_id
          WHERE tt.thing_id = t.id
            AND tt.location_id = t.location_id
            AND tag.name = :'tag'
      )
),
relations AS (
    -- Explicit links between exported items.
    SELECT l.from_thing_id AS from_id,
           l.to_thing_id AS to_id,
           dst.name AS to_name,
           l.kind AS kind
    FROM thing_links AS l
    JOIN selected_items AS src ON src.id = l.from_thing_id
                           AND src.location_id = l.location_id
    JOIN selected_items AS dst ON dst.id = l.to_thing_id
                           AND dst.location_id = l.location_id

    UNION ALL

    -- Containment links, provided both items are exported.
    SELECT child.id AS from_id,
           parent.id AS to_id,
           parent.name AS to_name,
           'contained_in'::text AS kind
    FROM selected_items AS child
    JOIN selected_items AS parent ON parent.id = child.container_id
                              AND parent.location_id = child.location_id
),
relations_by_item AS (
    SELECT
        from_id,
        json_agg(
            json_build_object(
                'kind', kind,
                'to_id', to_id::text,
                'to_name', to_name
            ) ORDER BY kind, to_name, to_id
        ) AS entries
    FROM relations
    GROUP BY from_id
),
items_json AS (
    SELECT COALESCE(
        json_agg(
            json_strip_nulls(json_build_object(
                'id', p.id::text,
                'item_type', p.item_type,
                'name', p.name,
                'brand', p.brand,
                'model', p.model,
                'quantity', p.quantity,
                'colour', p.colour,
                'condition', p.condition,
                'fields', p.fields,
                'notes', p.notes,
                'relations', COALESCE(r.entries, '[]'::json)
            )) ORDER BY p.name, p.id
        ),
        '[]'::json
    ) AS entries
    FROM selected_items AS p
    LEFT JOIN relations_by_item AS r ON r.from_id = p.id
)
SELECT json_build_object(
    'format',  :'format',
    'exported_at', to_char(
        CURRENT_TIMESTAMP AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS"Z"'
    ),
    'filter_tag', :'tag',
    'items', items_json.entries
)::text
FROM items_json
WHERE EXISTS (SELECT 1 FROM tags WHERE name = :'tag');
COMMIT;
