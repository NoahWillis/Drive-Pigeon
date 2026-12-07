Drive Pigeon
============

Start on Windows 10 or 11
------------------------
1. Install Python 3.10 or newer with Tcl/Tk support. The standard installer
   from https://www.python.org/downloads/windows/ includes Tcl/Tk by default.
2. Extract the entire ZIP into one folder.
3. Double-click Launch_Drive_Pigeon.bat, then click Scan C:.

The app runs with your normal user account and needs no Python packages.

Review disk usage
-----------------
Drive breakdown lists the top-level folders and files by scanned size.
Large files lists up to 300 files of at least 100 MB. Select a row and click
Open folder to review it in Explorer. You can move personal files you want
to keep to another drive, such as S:. For installed programs, use the
Installed apps button and the uninstall or move options Windows offers.

Scanned sizes are logical file sizes. Compressed or sparse files, hard
links, protected folders and cloud placeholders can make those totals
differ from actual space used. The free-space reading comes from Windows.

Clean up
--------
Old temp files shows up to 300 files in your local user temp folder on C:
that were created and last modified at least seven days ago. Use Ctrl-click
or Shift-click to select files, then click Recycle selected temp files.
The app asks for confirmation and Windows may skip files that are in use.
If Windows asks to permanently delete a file because it cannot recycle it,
choose Cancel to keep the file. Review the Recycle Bin in Windows before
emptying it. Files there still take up space on the original drive.

Use Windows storage to review Windows-managed temporary files and configure
Storage Sense if you want automatic maintenance.
