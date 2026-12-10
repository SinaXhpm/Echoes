using System;
using System.Collections.Generic;
using System.Text;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.VisualTree;
using Echoes.Helpers;
using Echoes.ViewModels;

namespace Echoes.Views;

public partial class CloudflareView : UserControl
{
    private static readonly FilePickerFileType JsonBackup = new("DNS backup (JSON)")
    {
        Patterns = new[] { "*.json" },
        MimeTypes = new[] { "application/json" },
    };

    private static readonly FilePickerFileType ZoneFile = new("BIND zone file")
    {
        Patterns = new[] { "*.txt", "*.zone" },
        MimeTypes = new[] { "text/plain" },
    };

    public CloudflareView()
    {
        InitializeComponent();
        // Esc (and Back on a phone, which sends Esc) clears the checked records before anything else happens
        AddHandler(KeyDownEvent, View_KeyDown, RoutingStrategies.Bubble);
    }

    private void View_KeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && DataContext is CloudflareViewModel vm && vm.EscapeChecks()) e.Handled = true;
    }

    // phones: a narrow record row drops its Edit / Delete buttons (styles: CfMain.narrow.touch) and opens on a tap. (The
    // main grid is built when the vault first opens, Views/Controls/Deferred: it reports itself through this event.)
    private void CfMain_Attached(object? sender, Avalonia.VisualTreeAttachmentEventArgs e)
    {
        if (sender is Control main) main.Classes.Set("touch", AppPlatform.IsMobile);
    }

    // Avalonia.Android turns the filters into MIME types and drops "All" once another type is listed, so a .zone file (no
    // MIME type of its own) couldn't be picked: Android offers every file. The contents are checked either way.
    private static FilePickerFileType[] OpenTypes(FilePickerFileType type)
        => OperatingSystem.IsAndroid() ? new[] { FilePickerFileTypes.All } : new[] { type, FilePickerFileTypes.All };

    // ---------- backup: the zone's records → a JSON file ----------
    private async void OnBackup(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not CloudflareViewModel vm || await vm.BuildBackupAsync() is not { } backup) return;
            var file = await PickSaveAsync("Back up DNS records", backup.FileName, "json", JsonBackup);
            if (file is null) return;
            await using (var stream = await file.OpenWriteAsync())
                await stream.WriteAsync(backup.Data);
            vm.ReportSaved($"Backup of {backup.Count} record{(backup.Count == 1 ? "" : "s")}", file.Name);
        }
        catch (Exception ex) { Report("Backup failed: " + ex.Message); }
    }

    // ---------- export: Cloudflare's BIND rendering of the zone ----------
    private async void OnExportZoneFile(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not CloudflareViewModel vm || await vm.ExportZoneFileAsync() is not { } export) return;
            var file = await PickSaveAsync("Export BIND zone file", export.FileName, "txt", ZoneFile);
            if (file is null) return;
            await using (var stream = await file.OpenWriteAsync())
                await stream.WriteAsync(Encoding.UTF8.GetBytes(export.Text));
            vm.ReportSaved("Zone file", file.Name);
        }
        catch (Exception ex) { Report("Export failed: " + ex.Message); }
    }

    // ---------- restore: pick a backup → the view-model validates it and shows a preview ----------
    private async void OnRestore(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not CloudflareViewModel vm) return;
            var top = TopLevel.GetTopLevel(this);
            if (top is null) return;
            IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Restore DNS records",
                AllowMultiple = false,
                FileTypeFilter = OpenTypes(JsonBackup),
            });
            if (files is not { Count: > 0 }) return;

            byte[] data;
            await using (var stream = await files[0].OpenReadAsync())
                data = await CloudflareBackup.ReadCappedAsync(stream);   // size-capped: the file is untrusted
            await vm.OpenRestoreAsync(data, files[0].Name);
        }
        catch (FormatException ex) { Report("Restore: " + ex.Message); }
        catch (Exception ex) { Report("Restore failed: " + ex.Message); }
    }

    // ---------- import: pick a BIND zone file → the view-model parses it and shows what would be added ----------
    private async void OnImportZoneFile(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not CloudflareViewModel vm) return;
            var top = TopLevel.GetTopLevel(this);
            if (top is null) return;
            IReadOnlyList<IStorageFile> files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Import a BIND zone file",
                AllowMultiple = false,
                FileTypeFilter = OpenTypes(ZoneFile),
            });
            if (files is not { Count: > 0 }) return;

            byte[] data;
            await using (var stream = await files[0].OpenReadAsync())
                data = await CloudflareBackup.ReadCappedAsync(stream, CloudflareZoneFile.MaxBytes);   // the file is untrusted
            await vm.OpenImportAsync(data, files[0].Name);
        }
        catch (FormatException) { Report($"Import: the file is larger than {CloudflareZoneFile.MaxBytes / 1024} KB, Cloudflare's limit for a zone file."); }
        catch (Exception ex) { Report("Import failed: " + ex.Message); }
    }

    private async System.Threading.Tasks.Task<IStorageFile?> PickSaveAsync(string title, string name, string extension, FilePickerFileType type)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top is null) return null;
        return await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title,
            SuggestedFileName = name,
            DefaultExtension = extension,
            FileTypeChoices = new[] { type },
            ShowOverwritePrompt = true,
        });
    }

    private void Report(string message)
    {
        if (DataContext is CloudflareViewModel vm) vm.ReportFileError(message);
    }

    // ---------- a click / tap on a record row (not on its pill or buttons) ----------
    // Desktop: a double-click edits; Shift+click checks the range from the last record checked by hand, Ctrl/Cmd+click
    // checks or unchecks one. A phone opens a record on one tap (its narrow rows have no Edit / Delete buttons, and the
    // editor has Delete); in selection mode the tap checks it instead. (Avalonia raises no Tapped for the second click
    // of a double-click, so DoubleTapped stands in for it.)
    private void OnRecordTapped(object? sender, TappedEventArgs e) => OnRecordTap(sender, e, twice: false);

    private void OnRecordDoubleTapped(object? sender, TappedEventArgs e) => OnRecordTap(sender, e, twice: true);

    private void OnRecordTap(object? sender, TappedEventArgs e, bool twice)
    {
        if (DataContext is not CloudflareViewModel vm) return;
        bool onCheck = false;
        // (sender: the record list, built when its tab is first shown)
        for (var v = e.Source as Avalonia.Visual; v != null && !ReferenceEquals(v, sender); v = v.GetVisualParent())
        {
            if (v is CheckBox box && box.Classes.Contains("recCheck")) onCheck = true;
            else if (v is Button) return;
            if (v is not ListBoxItem { DataContext: CfRecord rec }) continue;

            e.Handled = true;
            bool shift = (e.KeyModifiers & KeyModifiers.Shift) != 0;
            bool cmd = (e.KeyModifiers & (KeyModifiers.Control | KeyModifiers.Meta)) != 0;
            if (onCheck)
            {
                // the box has toggled itself: Shift spreads its new state over the range
                if (shift) vm.CheckRange(rec, rec.IsChecked);
                else vm.SetCheckAnchor(rec);
            }
            else if (rec.IsIdle)   // (saving or deleting: its box and buttons are disabled too)
            {
                if (shift) vm.CheckRange(rec, true);
                else if (cmd || (AppPlatform.IsMobile ? vm.ShowBulkBar : vm.IsSelecting)) vm.ToggleCheck(rec);
                else if ((twice || AppPlatform.IsMobile) && vm.EditRecordCommand.CanExecute(rec)) vm.EditRecordCommand.Execute(rec);
            }
            return;
        }
    }

    // The record list (built when the DNS tab first shows) sees its keys before its own handling, which would take Space
    // to select the row (and Ctrl+A to nothing, in a single-selection list); and a long press starts selection mode.
    private void RecordList_Attached(object? sender, Avalonia.VisualTreeAttachmentEventArgs e)
    {
        if (sender is not ListBox list) return;
        list.RemoveHandler(KeyDownEvent, RecordList_KeyDown);
        list.AddHandler(KeyDownEvent, RecordList_KeyDown, RoutingStrategies.Tunnel);
        list.RemoveHandler(HoldingEvent, RecordList_Holding);
        list.AddHandler(HoldingEvent, RecordList_Holding);
    }

    // Ctrl/Cmd+A checks every shown record; Space checks or unchecks the focused one (on a button, Space presses it).
    private void RecordList_KeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not CloudflareViewModel vm) return;
        var mods = e.KeyModifiers;
        if (e.Key == Key.A && (mods & (KeyModifiers.Control | KeyModifiers.Meta)) != 0
            && (mods & (KeyModifiers.Shift | KeyModifiers.Alt)) == 0)
        {
            vm.CheckAllShownCommand.Execute(null);
            e.Handled = true;
            return;
        }
        if (e.Key != Key.Space || mods != KeyModifiers.None) return;
        for (var v = e.Source as Avalonia.Visual; v != null && !ReferenceEquals(v, sender); v = v.GetVisualParent())
        {
            if (v is Button) return;
            if (v is ListBoxItem { DataContext: CfRecord rec })
            {
                if (rec.IsIdle) vm.ToggleCheck(rec);
                e.Handled = true;
                return;
            }
        }
    }

    // A long press on a row (touch / pen; not on its buttons, whose press shows their tip): selection mode, that record checked.
    private void RecordList_Holding(object? sender, HoldingRoutedEventArgs e)
    {
        if (e.HoldingState != HoldingState.Started || e.PointerType == PointerType.Mouse
            || DataContext is not CloudflareViewModel vm) return;
        for (var v = e.Source as Avalonia.Visual; v != null && !ReferenceEquals(v, sender); v = v.GetVisualParent())
        {
            if (v is Button) return;
            if (v is ListBoxItem { DataContext: CfRecord rec })
            {
                if (rec.IsIdle) vm.StartSelecting(rec);
                e.Handled = true;
                return;
            }
        }
    }
}
