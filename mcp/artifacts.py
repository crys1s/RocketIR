"""What each Windows artifact proves. The three artifact tools are built from this table."""

PROGRAMS = {
    "prefetch": (["windows:prefetch:execution"], "The program started. Holds the last run times. Off by default on Windows Server."),
    "bam": (["windows:registry:bam"], "The program ran under that user. Holds only the last run."),
    "userassist": (["windows:registry:userassist"], "That user started it from the desktop or Start menu. With number_of_executions 0 it may only have been in focus."),
    "pca": (["windows:pca_log:entry"], "The program ran. Windows 11 only."),
    "srum": (["windows:srum:application_usage", "windows:srum:network_usage"], "The program ran in the hour before the recorded time, and how much it read, wrote or sent."),
    "amcache": (["windows:registry:amcache"], "The file was present. NOT proof that it ran. Often holds its SHA-1."),
    "shimcache": (["windows:registry:appcompatcache"], "The file was present. NOT proof that it ran. The time is the file's own modified time, even where it says 'executed'."),
}
FILES = {
    "mft": (["fs:stat:ntfs"], "File times from the MFT. attribute_type 16 is easy to fake; 48 is harder. If 16 is much older than 48, suspect timestomping."),
    "file_times": (["fs:stat"], "File times as the file system reports them. Easy to fake; compare with the MFT."),
    "usn_journal": (["fs:ntfs:usn_change"], "The file changed at that moment, even if it is gone now. Goes back days, not months."),
    "recycle_bin": (["windows:metadata:deleted_item"], "A user sent the file to the Recycle Bin. Other deletions don't show here."),
}
USERS = {
    "shortcuts": (["windows:lnk:link"], "Someone opened that file or folder, perhaps on a drive that's no longer there."),
    "jump_lists": (["olecf:dest_list:entry"], "That program opened that file for the user."),
    "shellbags": (["windows:registry:bagmru", "windows:shell_item:file_entry"], "The user browsed to that folder. The time is often when the entry was updated."),
    "recent_lists": (["windows:registry:mrulist", "windows:registry:mrulistex", "windows:registry:office_mru", "windows:registry:office_mru_list",
                      "windows:registry:typedurls"], "Recently used items. Usually only the newest entry matches the time."),
    "remote_desktop": (["windows:registry:mstsc:mru"], "The user connected OUT to that host by Remote Desktop."),
    "network_drives": (["windows:registry:network_drive", "windows:registry:mount_points2"], "The user had that share or drive mapped."),
    "browsing": (["chrome:history:page_visited", "chrome:history:file_downloaded", "firefox:places:page_visited", "firefox:downloads:download",
                  "msiecf:url", "msie:webcache:container"], "Pages visited and files downloaded in that user's browser."),
}
ALL = {"programs_run": PROGRAMS, "file_activity": FILES, "user_activity": USERS}


def coverage(data_types: dict) -> dict:
    """Records per artifact for one host. 0 means none were parsed, not that nothing happened."""
    return {tool: {name: sum(data_types.get(t, 0) for t in types) for name, (types, _) in table.items()} for tool, table in ALL.items()}
