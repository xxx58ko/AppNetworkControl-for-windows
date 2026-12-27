using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace AppNetworkControl
{
    public enum DestinationKind { Internet, LocalNetwork, Unclassified }

    public struct BytePair
    {
        public long Upload, Download;
        internal void Add(TransferDirection direction, uint bytes)
        {
            if (direction == TransferDirection.Upload) Upload = checked(Upload + bytes);
            else Download = checked(Download + bytes);
        }
        internal static BytePair Subtract(BytePair end, BytePair start)
        {
            return new BytePair { Upload = end.Upload - start.Upload, Download = end.Download - start.Download };
        }
        internal void Add(BytePair pair)
        {
            Upload = checked(Upload + pair.Upload);
            Download = checked(Download + pair.Download);
        }
    }

    public struct TrafficTotals
    {
        public BytePair Internet, LocalNetwork, Unclassified;
        internal void Add(DestinationKind destination, TransferDirection direction, uint bytes)
        {
            switch (destination)
            {
                case DestinationKind.Internet: Internet.Add(direction, bytes); break;
                case DestinationKind.LocalNetwork: LocalNetwork.Add(direction, bytes); break;
                case DestinationKind.Unclassified: Unclassified.Add(direction, bytes); break;
                default: throw new ArgumentOutOfRangeException("destination");
            }
        }
        internal static TrafficTotals Subtract(TrafficTotals end, TrafficTotals start)
        {
            return new TrafficTotals {
                Internet = BytePair.Subtract(end.Internet, start.Internet),
                LocalNetwork = BytePair.Subtract(end.LocalNetwork, start.LocalNetwork),
                Unclassified = BytePair.Subtract(end.Unclassified, start.Unclassified)
            };
        }
        internal void Add(TrafficTotals totals)
        {
            Internet.Add(totals.Internet);
            LocalNetwork.Add(totals.LocalNetwork);
            Unclassified.Add(totals.Unclassified);
        }
    }

    public sealed class AppTraffic
    {
        public TrafficTotals WindowBytes, BytesInLastCompleteSecond;
        internal void Add(AppTraffic item)
        {
            WindowBytes.Add(item.WindowBytes);
            BytesInLastCompleteSecond.Add(item.BytesInLastCompleteSecond);
        }
        internal AppTraffic Except(AppTraffic item)
        {
            return new AppTraffic {
                WindowBytes = TrafficTotals.Subtract(WindowBytes, item.WindowBytes),
                BytesInLastCompleteSecond = TrafficTotals.Subtract(BytesInLastCompleteSecond, item.BytesInLastCompleteSecond)
            };
        }
    }

    // A single collector credits each accepted observation once. Capture failures are reported by its caller.
    public sealed class TrafficWindow
    {
        public const int DefaultMinutes = 30, MaximumMinutes = 1440;
        private struct Point { public long Second; public TrafficTotals Through; }
        private struct TrafficKey : IEquatable<TrafficKey>
        {
            public Guid App;
            public string Path;
            public bool Equals(TrafficKey other)
            { return App == other.App && StringComparer.OrdinalIgnoreCase.Equals(Path, other.Path); }
            public override bool Equals(object other) { return other is TrafficKey && Equals((TrafficKey)other); }
            public override int GetHashCode()
            { return App.GetHashCode() ^ (Path == null ? 0 : StringComparer.OrdinalIgnoreCase.GetHashCode(Path)); }
        }

        private sealed class History
        {
            private readonly List<Point> points = new List<Point>();
            private int first;
            public long LastSecond { get { return points[points.Count - 1].Second; } }

            public void Add(long second, DestinationKind destination, TransferDirection direction, uint bytes)
            {
                int last = points.Count - 1;
                Point point = last < 0 ? new Point() : points[last];
                point.Through.Add(destination, direction, bytes);
                if (last >= 0 && point.Second == second) { points[last] = point; return; }
                point.Second = second;
                points.Add(point);
            }

            private int FirstAtOrAfter(long second)
            {
                int left = first, right = points.Count;
                while (left < right)
                {
                    int middle = left + (right - left) / 2;
                    if (points[middle].Second < second) left = middle + 1;
                    else right = middle;
                }
                return left;
            }

            public TrafficTotals Before(long second)
            {
                int index = FirstAtOrAfter(second) - 1;
                return index < first ? new TrafficTotals() : points[index].Through;
            }

            public void Trim(long cutoff)
            {
                // Keep the preceding cumulative point as the subtraction baseline.
                first = Math.Max(first, FirstAtOrAfter(cutoff) - 1);
                if (first >= 256 && first >= points.Count / 3)
                {
                    points.RemoveRange(0, first);
                    first = 0;
                }
            }
        }

        private readonly object sync = new object();
        private readonly Dictionary<TrafficKey, History> histories = new Dictionary<TrafficKey, History>();
        private readonly Func<long> clock;
        private long lastSweep = -60;

        public TrafficWindow() : this(delegate { return Stopwatch.GetTimestamp() / Stopwatch.Frequency; }) { }
        internal TrafficWindow(Func<long> clock) { this.clock = clock; }

        private void Prune(long now)
        {
            if (now - lastSweep < 60) return;
            long firstSecond = now - 60L * MaximumMinutes;
            var expired = new List<TrafficKey>();
            foreach (var pair in histories)
            {
                if (pair.Value.LastSecond < firstSecond) expired.Add(pair.Key);
                else pair.Value.Trim(firstSecond);
            }
            foreach (var key in expired) histories.Remove(key);
            lastSweep = now;
        }

        public void Record(Guid app, DestinationKind destination, TransferDirection direction, uint bytes)
        { Record(app, null, destination, direction, bytes); }

        internal void Record(Guid app, string component, DestinationKind destination, TransferDirection direction, uint bytes)
        {
            if (direction != TransferDirection.Upload && direction != TransferDirection.Download)
                throw new ArgumentOutOfRangeException("direction");
            if (destination != DestinationKind.Internet && destination != DestinationKind.LocalNetwork &&
                    destination != DestinationKind.Unclassified) throw new ArgumentOutOfRangeException("destination");
            if (bytes == 0) return;
            if (app == Guid.Empty) destination = DestinationKind.Unclassified;
            var key = new TrafficKey { App = app, Path = app == Guid.Empty ? null : component };
            lock (sync)
            {
                long now = clock();
                Prune(now);
                History history;
                if (!histories.TryGetValue(key, out history)) histories.Add(key, history = new History());
                history.Add(now, destination, direction, bytes);
            }
        }

        // Both windows end at the last complete second, independent of wall-clock corrections.
        public Dictionary<Guid, AppTraffic> Snapshot(int minutes)
        {
            Dictionary<string, Dictionary<string, AppTraffic>> components;
            return Snapshot(minutes, out components);
        }

        internal Dictionary<Guid, AppTraffic> Snapshot(int minutes, out Dictionary<string, Dictionary<string, AppTraffic>> components)
        {
            if (minutes < 1 || minutes > MaximumMinutes) throw new ArgumentOutOfRangeException("minutes");
            components = new Dictionary<string, Dictionary<string, AppTraffic>>();
            lock (sync)
            {
                long now = clock();
                Prune(now);
                long start = now - 60L * minutes;
                Dictionary<Guid, AppTraffic> result = new Dictionary<Guid, AppTraffic>();
                foreach (var pair in histories)
                {
                    if (pair.Value.LastSecond < start) continue;
                    TrafficTotals through = pair.Value.Before(now);
                    var item = new AppTraffic {
                        WindowBytes = TrafficTotals.Subtract(through, pair.Value.Before(start)),
                        BytesInLastCompleteSecond = TrafficTotals.Subtract(through, pair.Value.Before(now - 1))
                    };
                    AppTraffic app;
                    if (!result.TryGetValue(pair.Key.App, out app)) result.Add(pair.Key.App, app = new AppTraffic());
                    app.Add(item);
                    if (pair.Key.Path == null) continue;
                    string id = pair.Key.App.ToString("D");
                    Dictionary<string, AppTraffic> files;
                    if (!components.TryGetValue(id, out files))
                        components.Add(id, files = new Dictionary<string, AppTraffic>(StringComparer.OrdinalIgnoreCase));
                    files.Add(pair.Key.Path.ToUpperInvariant(), item);
                }
                return result;
            }
        }
    }
}
