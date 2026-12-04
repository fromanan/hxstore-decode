import gzip
import os

from hxdecode.sync_categories import iter_master_categories


def write_master_response(profile, sequence, stamp, name, *, status="Success"):
    folder = profile / "Osa"
    folder.mkdir(exist_ok=True)
    path = folder / f"fixture.GetMasterCategoryList.{sequence}.res.xmlgz"
    with gzip.open(path, "wt") as stream:
        stream.write(f"""
        <response><AccountId>fixture-account</AccountId><LogTime>{stamp}</LogTime><StatusCode>{status}</StatusCode>
          <GetMasterCategoryList><MasterCategoryList><Id>pii:0123456789abcdef</Id>
            <CategoryName>{name}</CategoryName><Color>5</Color>
          </MasterCategoryList></GetMasterCategoryList>
        </response>
        """)
    return path


def test_master_categories_use_successful_sync_time_instead_of_file_time(tmp_path):
    old = write_master_response(tmp_path, 1, "2026-10-01T12:00:00Z", "Old")
    new = write_master_response(tmp_path, 2, "2026-10-02T12:00:00Z", "Planning")
    write_master_response(tmp_path, 3, "2026-10-03T12:00:00Z", "Failed", status="Failed")
    os.utime(old, (1000, 1000))
    os.utime(new, (500, 500))
    [category] = iter_master_categories(tmp_path)
    assert category.category_id == "pii:0123456789abcdef"
    assert (category.label, category.observed_at) == ("Planning", "2026-10-02T12:00:00+00:00")


def test_master_categories_withhold_conflicting_snapshots_at_the_same_time(tmp_path):
    stamp = "2026-10-02T12:00:00Z"
    write_master_response(tmp_path, 1, stamp, "Planning")
    write_master_response(tmp_path, 2, stamp, "Other")
    assert list(iter_master_categories(tmp_path)) == []


def test_account_categories_keep_successful_snapshot_after_failed_response(tmp_path):
    from hxdecode.sync_categories import iter_sync_categories

    folder = tmp_path / "Osa"
    folder.mkdir()
    for day, status in [(1, "Ok"), (2, "Failed")]:
        path = folder / f"fixture.GetCategoryList.{day}.res.xmlgz"
        with gzip.open(path, "wt") as stream:
            stream.write(f"""
            <response><AccountId>fixture-account</AccountId>
              <LogTime>2026-10-0{day}T12:00:00Z</LogTime><StatusCode>{status}</StatusCode>
              <Content><Category><Id>{day}</Id><Name>Planning</Name></Category></Content>
            </response>
            """)
    [category] = iter_sync_categories(tmp_path)
    assert category.category_id == "1"
