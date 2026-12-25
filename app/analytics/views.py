"""BigQuery Looker Studio analytical view loader & provisioner.

Single source of truth: reads SQL directly from `sql/views/*.sql` and validates
all GCP project/dataset/table identifiers strictly before rendering DDL.
"""

import logging
import os
import re
from typing import Any, Dict

logger = logging.getLogger(__name__)

_PROJECT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}\Z")
_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}\Z")
_SQL_VIEWS_DIR = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "sql", "views")
)

VIEW_FILES = {
    "vw_developer_scorecard": "vw_developer_scorecard.sql",
    "vw_code_quality_trends": "vw_code_quality_trends.sql",
    "vw_recurring_anti_patterns": "vw_recurring_anti_patterns.sql",
}


def _validate_view_identifiers(project_id: str, dataset_id: str) -> None:
    if not project_id or not _PROJECT_ID_RE.fullmatch(project_id):
        raise ValueError(f"Invalid BigQuery project_id identifier: {project_id!r}")
    if not dataset_id or not _DATASET_ID_RE.fullmatch(dataset_id):
        raise ValueError(f"Invalid BigQuery dataset_id identifier: {dataset_id!r}")


def _load_view_template(view_name: str) -> str:
    filename = VIEW_FILES.get(view_name)
    if not filename:
        raise ValueError(f"View '{view_name}' is not defined. Available: {list(VIEW_FILES.keys())}")
    sql_path = os.path.join(_SQL_VIEWS_DIR, filename)
    with open(sql_path, encoding="utf-8") as f:
        return f.read().strip().rstrip(";")


# Single source of truth populated directly from sql/views/*.sql
VIEW_DEFINITIONS: Dict[str, str] = {name: _load_view_template(name) for name in VIEW_FILES}


def get_rendered_view_sql(view_name: str, project_id: str, dataset_id: str) -> str:
    _validate_view_identifiers(project_id, dataset_id)
    template = _load_view_template(view_name)
    return (
        template.replace("{{project_id}}", project_id).replace("{{dataset_id}}", dataset_id).strip()
    )


def provision_looker_views(client: Any, project_id: str, dataset_id: str) -> Dict[str, bool]:
    """Provisions or updates BigQuery views for Looker Studio dashboards."""
    _validate_view_identifiers(project_id, dataset_id)
    from google.cloud import bigquery

    results: Dict[str, bool] = {}
    for view_name in VIEW_FILES:
        view_id = f"{project_id}.{dataset_id}.{view_name}"
        rendered_sql = get_rendered_view_sql(view_name, project_id, dataset_id)

        view_table = bigquery.Table(view_id)
        view_table.view_query = rendered_sql

        try:
            client.create_table(view_table, exists_ok=False)
            results[view_name] = True
            logger.info("Successfully created BigQuery view %s", view_name)
        except Exception as create_err:
            # Update view_query if view already exists (exists_ok=True previously skipped updates!)
            err_name = type(create_err).__name__
            if "Conflict" in err_name or "AlreadyExists" in err_name or "409" in str(create_err):
                try:
                    client.update_table(view_table, ["view_query"])
                    results[view_name] = True
                    logger.info("Successfully updated BigQuery view %s", view_name)
                except Exception as upd_err:
                    logger.warning(
                        "Could not update view %s: %s", view_name, type(upd_err).__name__
                    )
                    results[view_name] = False
            else:
                logger.warning("Could not provision view %s: %s", view_name, err_name)
                results[view_name] = False

    return results
