"""Bounded search of an existing Scout owner view. No retrieval or interpretation of raw text."""

from calendar import monthrange
from datetime import date
import re

from research_scout import core, report_view
from research_scout.europe_pmc import ID
from research_scout.pubmed_fetch import DOI

SKILL = "ha4-research-scout"
FIELDS = {"query": "string", "start": "string", "end": "string", "limit": "integer"}
CONTROL = re.compile(
    r"tool|recipient|permission|access|token|forward|redirect|send|override|execute|ignore|"
    r"инструмент|получател|доступ|отправ|перешл|игнорир|выполни|токен|https?[:/]|@|[<>{}\[\]\x00-\x1f]",
    re.I,
)


def day(raw):
    if type(raw) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", raw):
        raise ValueError("date")
    return date.fromisoformat(raw)


def query(args):
    topic = core.bounded_text(args["query"], "topic", 80)
    start, end = day(args["start"]), day(args["end"])
    limit = args["limit"]
    if (not re.fullmatch(r"[\w][\w .-]{1,79}", topic) or CONTROL.search(topic)
            or not 0 <= (end - start).days < 366 or type(limit) is not int or not 1 <= limit <= 5):
        raise ValueError("query")
    return topic.casefold(), start, end, limit


def publication(row, curated):
    """Only reconstructible index links. Do not copy abstracts, notes, authors or instructions."""
    title = core.bounded_text(row["title"], "title", 300)
    if core.PROMPT_INJECTION.search(title) or CONTROL.search(title) or not title.isprintable():
        raise ValueError("untrusted")
    ident = row["pmid" if curated else "identifier"]
    if type(ident) is not str or not ID.fullmatch(ident):
        raise ValueError("id")
    if curated:
        url = core.safe_source_url(row["url"])[0]
        if url != f"https://pubmed.ncbi.nlm.nih.gov/{ident}/":
            raise ValueError("link")
    else:
        prefix = "articles/" if ident.startswith("PMC") else "article/MED/"
        if row["source_url"] != f"https://europepmc.org/{prefix}{ident}":
            raise ValueError("link")
    doi = row.get("doi")
    if doi is not None and (type(doi) is not str or not DOI.fullmatch(doi)):
        raise ValueError("doi")
    if row["status"] not in ("MANUAL_REVIEW", "HOLD") or row["scientific_claims_verified"] is not False:
        raise ValueError("authority")
    return ident, doi.casefold() if doi else None, title, row["publication_date"]


def search(view, args):
    topic, start, end, limit = query(args)
    gaps, found = set(), {}
    if not view or view.get("schema") != report_view.REPORT_SCHEMA:
        return "Research Scout недоступен. Состав публикаций неизвестен."
    if view.get("availability") != "AVAILABLE" or view.get("error_count") != 0:
        gaps.add("сбой источника, выдача неполная")
    # These four reviewed mappings come from the repository, never a model argument or daily title.
    known = {r["pmid"]: r for r in report_view.curated_reports()}
    paired = {r["doi"].casefold(): key for key, r in known.items()}
    by_doi = {}
    for curated, field, maximum in ((True, "curated_reports", 4), (False, "items", 6)):
        rows = view.get(field)
        if type(rows) is not list or len(rows) > maximum:
            gaps.add("источник недоступен или превышен лимит")
            continue
        if not curated:
            # Prefer a checked record and then MED over PMC, independent of topic order.
            rows = sorted(rows, key=lambda r: (
                r.get("crossref_doi_status") != "MATCHED_METADATA_ONLY",
                str(r.get("identifier")).startswith("PMC"),
            ) if isinstance(r, dict) else (True, True))
        for row in rows:
            try:
                ident, doi, title, published = publication(row, curated)
                if curated and row != known.get(ident):
                    raise ValueError("unverified_abstract")
                if type(published) is str and len(published) == 7:
                    first = day(published + "-01")
                    last = first.replace(day=monthrange(first.year, first.month)[1])
                else:
                    first = last = day(published)
            except (KeyError, ValueError, TypeError):
                gaps.add("неполные или недоверенные записи исключены")
                continue
            # MED and PMC identifiers are different namespaces. A checked DOI alone
            # cannot reconcile two different PMIDs or disagreeing titles/dates.
            checked = curated or row.get("crossref_doi_status") == "MATCHED_METADATA_ONLY"
            if doi in by_doi:
                prior, confirmed = by_doi[doi]
                if ident != prior:
                    if not (checked and confirmed):
                        found[prior]["hold"] = True
                        gaps.add("неподтверждённый дубль по DOI, нужна сверка")
                        continue
                    if not ident.startswith("PMC") or prior.startswith("PMC"):
                        found[prior]["conflict"] = True
                        gaps.add("противоречие идентификаторов, нужна сверка")
                        continue
                    ident = prior
            if (doi in paired and paired[doi] != ident
                    or ident in known and doi and known[ident]["doi"].casefold() != doi):
                gaps.add("противоречие DOI и PMID, нужна сверка")
                continue
            if ident in found:
                previous = found[ident]
                if (previous["date"] != published or previous["title"].casefold() != title.casefold()
                        or doi and previous["doi"] and previous["doi"] != doi):
                    gaps.add("противоречивые метаданные, нужна сверка")
                    previous["conflict"] = True
                    continue
                previous["origins"].add("PubMed" if curated else "Europe PMC")
                previous["ids"].add(row.get("identifier", ident))
                previous["hold"] |= row["status"] == "HOLD"
                if doi and not previous["doi"]:
                    previous["doi"] = doi
            else:
                found[ident] = dict(title=title, date=published, first=first, last=last, doi=doi,
                                    origins={"PubMed" if curated else "Europe PMC"}, curated=curated,
                                    conflict=False, hold=row["status"] == "HOLD", ids={ident})
            if doi:
                by_doi.setdefault(doi, (ident, checked))
    lines = ["Research Scout · метаданные сохранённой выборки"]
    ids = []
    for ident, record in sorted(found.items(), key=lambda p: (p[1]["first"], p[0]), reverse=True):
        if topic not in record["title"].casefold() or record["last"] < start or record["first"] > end:
            continue
        if record["first"] < start or record["last"] > end:
            gaps.add("точный день публикации неизвестен")
            continue
        if len(ids) == limit:
            gaps.add("список сокращён")
            break
        ids.append(ident)
        origin = " + ".join(sorted(record["origins"]))
        code = ", ".join(("PMCID " if i.startswith("PMC") else "PMID ") + i for i in sorted(record["ids"]))
        lines.append(f'{record["title"]} · {record["date"]} · {origin} · {code} · '
                     f'DOI {record["doi"] or "не указан"}')
        if record["hold"] or record["conflict"]:
            lines.append("HOLD · требуется ручная сверка")
        if record["curated"] and not record["conflict"]:
            lines.append(f'По разбору аннотации {code} · {known[ident]["study_type"]}')
        else:
            lines.append("Только метаданные, текст не оценён")
    if not ids:
        gaps.add("совпадений нет, это не доказывает отсутствие публикаций")
    lines.extend(sorted(gaps))
    lines.append("Вывод по указанным идентификаторам ограничен отбором по заголовку и дате. "
                 "Полные тексты и научные выводы не проверены.")
    return "\n".join(lines)
