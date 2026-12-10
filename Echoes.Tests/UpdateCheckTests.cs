using Echoes.ViewModels;

namespace Echoes.Tests;

/// <summary>The About box's update line: an update, the same version, or a build newer than GitHub's "Latest" release
/// (a pre-release not promoted yet, issue #5).</summary>
public sealed class UpdateCheckTests
{
    [Fact]
    public void NewerRelease_IsAnUpdate()
    {
        var (available, detail) = MainViewModel.DescribeRelease("1.2.0", "1.0.0", "12:00");
        Assert.True(available);
        Assert.Equal("v1.2.0 is out (you have v1.0.0) · 12:00", detail);
    }

    [Fact]
    public void SameVersion_NamesTheLatestRelease()
    {
        var (available, detail) = MainViewModel.DescribeRelease("1.2.0", "1.2.0", "12:00");
        Assert.False(available);
        Assert.Equal("Latest release: v1.2.0 · checked 12:00", detail);
    }

    [Fact]
    public void BuildNewerThanTheLatestRelease_IsUpToDate_NotOfferedAnOlderOne()
    {
        var (available, detail) = MainViewModel.DescribeRelease("1.0.0", "1.2.0", "12:00");
        Assert.False(available);
        Assert.Equal("Up to date: v1.2.0 is newer than GitHub's latest release (v1.0.0) · checked 12:00", detail);
    }

    [Fact]
    public void UnreadableVersion_IsNeverAnUpdate()
    {
        var (available, detail) = MainViewModel.DescribeRelease("next", "1.2.0", "12:00");
        Assert.False(available);
        Assert.Equal("Latest release: vnext · checked 12:00", detail);
    }
}
