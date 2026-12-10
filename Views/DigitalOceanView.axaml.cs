using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.VisualTree;
using Echoes.Helpers;
using Echoes.ViewModels;

namespace Echoes.Views;

/// <summary>
/// The DigitalOcean tool. Code here is only what the view-model can't do itself: the taps that open a droplet's
/// details or a record on a phone.
/// </summary>
public partial class DigitalOceanView : UserControl
{
    public DigitalOceanView()
    {
        InitializeComponent();
    }

    // phones: a narrow record row drops its Edit button and opens on a tap
    private void DoMain_Attached(object? sender, Avalonia.VisualTreeAttachmentEventArgs e)
    {
        if (sender is Control main) main.Classes.Set("touch", AppPlatform.IsMobile);
    }

    private bool IsNarrow => this.FindControl<Grid>("DoMain")?.Classes.Contains("narrow") == true;

    // ---------- droplets: a tap on a phone shows the droplet's details in place of the list ----------
    private void OnDropletTapped(object? sender, TappedEventArgs e)
    {
        if (!IsNarrow || DataContext is not DigitalOceanViewModel vm) return;
        for (var v = e.Source as Avalonia.Visual; v != null && !ReferenceEquals(v, sender); v = v.GetVisualParent())
            if (v is ListBoxItem { DataContext: DoDroplet })
            {
                vm.OpenDropletDetails();
                return;
            }
    }

    // ---------- records: double-click (a tap on a phone) opens the editor, not on the row's buttons ----------
    private void OnRecordTapped(object? sender, TappedEventArgs e)
    {
        if (AppPlatform.IsMobile) OnRecordDoubleTapped(sender, e);
    }

    private void OnRecordDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is not DigitalOceanViewModel vm) return;
        for (var v = e.Source as Avalonia.Visual; v != null && !ReferenceEquals(v, sender); v = v.GetVisualParent())
        {
            if (v is Button) return;
            if (v is ListBoxItem { DataContext: DoRecord rec })
            {
                if (vm.EditRecordCommand.CanExecute(rec)) vm.EditRecordCommand.Execute(rec);
                e.Handled = true;
                return;
            }
        }
    }
}
