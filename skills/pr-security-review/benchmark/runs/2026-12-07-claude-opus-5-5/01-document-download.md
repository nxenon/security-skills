## Security review: Add single-document view and download endpoints (app/routes/documents.py)

**Scope:** 1 file changed, 1 security-relevant. Base: 4b1e2c0, head: 9a7f3d1. Scanners: none.
**Result:** 2 findings, 2 high. Do not merge before fixing #1 and #2.

### 1. Any logged-in user can download any document (IDOR) (High, Confirmed)

**Where:** `app/routes/documents.py:29`
**What:** The new download route loads the document by its numeric ID only and streams the stored file. It never checks that the document belongs to `current_user`, unlike `list_documents` and `delete_document` in the same file, which both filter by `owner_id`.
**Evidence:**
```python
@bp.get("/documents/<int:doc_id>/download")
@login_required
def download_document(doc_id):
    doc = Document.query.get_or_404(doc_id)          # no owner filter
    return send_file(storage_path(doc.stored_name), download_name=doc.filename)
```
Path: `doc_id` from URL (attacker-chosen, sequential integer) -> `Document.query.get_or_404(doc_id)` -> `send_file(...)`. The only control is `@login_required`, which checks authentication, not ownership. The existing routes filter by owner explicitly (`filter_by(owner_id=current_user.id)`), so there is no global owner scope on `Document.query`.
**Impact:** Any registered user can download every other user's files by iterating `/documents/1/download`, `/documents/2/download`, ...
**Fix:**
```python
doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()
```

### 2. Any logged-in user can read any document's metadata (IDOR) (High, Confirmed)

**Where:** `app/routes/documents.py:20`
**What:** The new `get_document` route returns `doc.to_dict()` for any ID without an ownership check. It also returns 404 only for missing IDs, so it reveals which IDs exist.
**Evidence:**
```python
@bp.get("/documents/<int:doc_id>")
@login_required
def get_document(doc_id):
    doc = Document.query.get(doc_id)                 # no owner filter
    if doc is None:
        abort(404)
    return jsonify(doc.to_dict())
```
Path: `doc_id` from URL -> `Document.query.get` -> `jsonify(doc.to_dict())`. Same reasoning as #1: only `@login_required` applies.
**Impact:** Any registered user can enumerate all documents and read their metadata (at least file names and whatever else `to_dict()` serialises, which is not visible in the diff) for every other user.
**Fix:**
```python
doc = Document.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()
return jsonify(doc.to_dict())
```

### Hardening notes
- Consider a single helper (e.g. `get_owned_document_or_404(doc_id)`) used by every per-document route, so new routes cannot forget the owner filter.
- Add tests that request another user's document on each per-document route and expect 404.

### Checked and fine
- Both new routes are behind `@login_required`.
- `send_file` path is built from server-side `doc.stored_name`, not from user input; `doc.filename` is only used as the download name.
- Existing `list_documents` and `delete_document` keep their `owner_id` filters.

### Not reviewed
- `storage_path` (`app/storage`) and `Document.to_dict()` (`app/models`) are not in the diff; whether `storage_path` confines paths to the storage directory and which fields `to_dict()` exposes is unknown.
