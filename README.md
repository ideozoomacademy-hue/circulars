# Circulars
Password-locked search page. All files here are encrypted.

New batches are added with `node tools/add-part.mjs rows.json pN`: each batch gets its own key, locked to the owner key, so the old key isn't needed. The page reads every batch named in f/parts.json.
