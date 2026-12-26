using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using X509Location = System.Security.Cryptography.X509Certificates.StoreLocation;

namespace Kisib
{
    internal sealed partial class ExplorerForm
    {
        private GroupsRoot groups;

        private void InitializeBlocking(MainMenu menu, FlowLayoutPanel toolbar)
        {
            MenuItem block = new MenuItem("&Block");
            block.MenuItems.Add(new MenuItem("Block selected &group...", delegate { BlockSelectedGroup(); }));
            block.MenuItems.Add(new MenuItem("Block selected &certificate...", delegate { BlockSelectedCertificate(); }));
            block.MenuItems.Add(new MenuItem("Block by &bloc and continent...", delegate { OpenBlocBoard(); }, Shortcut.CtrlB));
            block.MenuItems.Add(new MenuItem("-"));
            block.MenuItems.Add(new MenuItem("&Undo last change", delegate { UndoLastBlock(); }));
            block.MenuItems.Add(new MenuItem("U&nblock selected certificate", delegate { UnblockSelectedCertificate(); }));
            block.MenuItems.Add(new MenuItem("&Restore / Heal Windows and HTTPS roots", delegate { RestoreHeal(); }));
            block.MenuItems.Add(new MenuItem("-"));
            block.MenuItems.Add(new MenuItem("Block &history", delegate { ShowBlockHistory(); }));
            InitializeRules(block);
            menu.MenuItems.Add(menu.MenuItems.Count - 1, block);
            Button blocs = new Button { Text = "Block by bloc...", AutoSize = true };
            Button blockCert = new Button { Text = "Block selected", AutoSize = true };
            Button unblock = new Button { Text = "Unblock selected", AutoSize = true };
            undoButton.Text = "Undo last change"; undoButton.AutoSize = true;
            healButton.Text = "Restore / Heal"; healButton.AutoSize = true;
            blocs.Click += delegate { OpenBlocBoard(); };
            blockCert.Click += delegate { BlockSelectedCertificate(); };
            unblock.Click += delegate { UnblockSelectedCertificate(); };
            undoButton.Click += delegate { UndoLastBlock(); };
            healButton.Click += delegate { RestoreHeal(); };
            toolbar.Controls.AddRange(new Control[] { blocs, blockCert, unblock, undoButton, healButton });
            EmojiText.AttachTo(groupTree);
            groupTree.NodeMouseDoubleClick += delegate(object sender, TreeNodeMouseClickEventArgs e)
            { string tag = e.Node.Tag as string; if (tag == "groups:board" || tag == "groups:Blocs" || tag == "groups:Continents") OpenBlocBoard(); };
        }

        // ---- Groups tree -------------------------------------------------------------

        private void AddGroupTree(Snapshot result, HashSet<string> expanded)
        {
            groups = result.Groups ?? GroupCatalog.Build(result, sourceDirectory);
            TreeNode root = new TreeNode("Groups" + (groups.Error == null ? "" : " [error]")) { Tag = "groups" };
            groupTree.BeginUpdate(); groupTree.Nodes.Clear();
            groupTree.Nodes.Add(root);
            try {
            if (groups.Error != null) { root.Nodes.Add(new TreeNode("Could not load: " + groups.Error) { Tag = "groups:error" }); return; }
            root.Nodes.Add(new TreeNode("Block by bloc and continent... (double-click)") { Tag = "groups:board", ForeColor = Color.Firebrick });
            AddFolder(root, "Blocs", groups.Tags, expanded);
            AddFolder(root, "Continents", groups.Continents, expanded);
            AddFolder(root, "Countries", groups.Countries, expanded);
            AddFolder(root, "Owners", groups.Owners, expanded);
            AddFolder(root, "Status", groups.Status, expanded);
            AddFolder(root, "My tags (private)", groups.Mine, expanded);
            root.Expand();
            foreach (TreeNode node in root.Nodes) if (expanded.Contains(NodeKey(node))) node.Expand();
            } finally { groupTree.EndUpdate(); }
        }

        private void AddFolder(TreeNode root, string name, List<GroupNode> items, HashSet<string> expanded)
        {
            TreeNode folder = new TreeNode(name + " (" + items.Count + ")") { Tag = "groups:" + name };
            root.Nodes.Add(folder);
            foreach (GroupNode group in items)
            {
                GroupNode enabled = GroupCatalog.Filtered(group, "enabled", groups.Blocked), blocked = GroupCatalog.Filtered(group, "blocked", groups.Blocked);
                TreeNode node = new TreeNode((group.Kind == "tag" ? GroupCatalog.BlocTitle(group.Label) : group.Label) + " (" + group.Members.Count + ")") { Tag = group };
                node.Nodes.Add(new TreeNode("Enabled (" + enabled.Members.Count + ")") { Tag = enabled });
                node.Nodes.Add(new TreeNode("Blocked (" + blocked.Members.Count + ")") { Tag = blocked, ForeColor = blocked.Members.Count > 0 ? Color.DarkRed : SystemColors.WindowText });
                folder.Nodes.Add(node);
                if (expanded.Contains(NodeKey(node))) node.Expand();
            }
        }

        private bool SelectGroup(object selected, HashSet<string> keys)
        {
            GroupNode group = selected as GroupNode;
            if (group != null)
            {
                keys.UnionWith(group.Members);
                address.Text = "Groups\\" + group.Kind + "\\" + group.Label + (group.Filter == "all" ? "" : "\\" + group.Filter);
                StringBuilder text = new StringBuilder();
                text.AppendLine(group.Kind + ": " + group.Label + " — " + group.Filter + " — " + group.Members.Count + " certificates");
                text.AppendLine("Membership comes from data\\countries_monarchy_bric.csv and data\\owners.csv. Tags stack; each certificate lists why it is here.");
                text.AppendLine("Blocked = present in a Disallowed store (Windows' untrusted list). Enabled = not in any Disallowed store.");
                text.AppendLine();
                foreach (string id in group.Members.OrderBy(id => snapshot.Certificates[id].SubjectShortName, StringComparer.OrdinalIgnoreCase))
                    text.AppendLine(snapshot.Certificates[id].SubjectShortName + "  <=  " + String.Join("; ", group.Why[id].ToArray()));
                nodeDetails = text.ToString();
                return true;
            }
            string folder = selected as string;
            if (folder != null && folder.StartsWith("groups", StringComparison.Ordinal))
            {
                address.Text = "Groups";
                nodeDetails = "Groups are built from the data folder and your own tags:\r\n" +
                    "  Blocs: 👑 the crowns  🏛️ EU: columns and committees  🧱 BRICS: the bricks  🤡 Basel / CBDC: crowns lookin like clowns  💃 supranational corps runnin mad\r\n" +
                    "  Continents: the seven continents from the UN country list (M49); Middle East is a region inside Asia\r\n" +
                    "  countries_monarchy_bric.csv: continent, region, monarchy, crown_territory_of, eu, bric_core, brics_plus, basel, tags, your_group, with sources\r\n" +
                    "  owners.csv: CA owner by subject/issuer O= (exact or contains), with tags; CCADB adds every listed CA owner\r\n" +
                    "  Status: blocked by kisib, blocked before kisib, not on this PC, expired, weak, incident\r\n" +
                    "  My tags: yours only, kept in " + Storage.FolderName + ", never in the public repo\r\n" +
                    "Double-click 'Block by bloc and continent...' (Ctrl+B) to pick blocs and continents and see what they catch. F5 regroups.\r\n" +
                    (groups != null && groups.Error != null ? "\r\nLoad error: " + groups.Error : "");
                return true;
            }
            return false;
        }

        // ---- Blocking ----------------------------------------------------------------

        private void BlockSelectedGroup()
        {
            GroupNode group = groupTree.SelectedNode == null ? null : groupTree.SelectedNode.Tag as GroupNode;
            if (snapshot == null || group == null) { ShowText("Block group", "Select a group (or its Enabled branch) under Groups in the left tree first."); return; }
            GroupNode source = group.Filter == "all" ? group : group.Parent ?? group;
            List<CertificateRecord> chosen = source.Members.Select(id => snapshot.Certificates[id]).ToList();
            ShowBlockDialog(chosen, delegate(CertificateRecord c) { SortedSet<string> why; return source.Why.TryGetValue(c.Identity, out why) ? String.Join("; ", why.ToArray()) : ""; }, source.Kind + " " + source.Label, source);
        }

        private void BlockSelectedCertificate()
        {
            CertificateRecord cert = SelectedCertificate();
            if (snapshot == null || cert == null) { ShowText("Block certificate", "Select a certificate in the list first."); return; }
            ShowBlockDialog(new List<CertificateRecord> { cert }, delegate { return "selected certificate"; }, "certificate " + cert.SubjectShortName, null);
        }

        private void ShowBlockDialog(List<CertificateRecord> chosen, Func<CertificateRecord, string> reason, string label, GroupNode ruleGroup)
        { ShowBlockDialog(chosen, reason, label, ruleGroup == null ? new List<GroupNode>() : new List<GroupNode> { ruleGroup }, ruleGroup != null); }

        private void ShowBlockDialog(List<CertificateRecord> chosen, Func<CertificateRecord, string> reason, string label, List<GroupNode> ruleGroups, bool keepDefault)
        {
            bool elevated = BlockEngine.IsElevated();
            using (Form dialog = new Form { Text = "Block — preview: " + label, Size = new Size(1150, 600), Font = Font, StartPosition = FormStartPosition.CenterParent })
            {
                FlowLayoutPanel scopePanel = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 30, Padding = new Padding(4) };
                RadioButton user = new RadioButton { Text = "This user (CURRENT_USER\\Disallowed)", AutoSize = true, Checked = true };
                RadioButton machine = new RadioButton { Text = "Whole PC (LOCAL_MACHINE\\Disallowed)" + (elevated ? "" : " — run kisib as administrator to use"), AutoSize = true, Enabled = elevated };
                scopePanel.Controls.AddRange(new Control[] { user, machine });
                ListView grid = new ListView();
                SetupGrid(grid, new string[] { "Action", "Subject CN", "Issuer CN", "C=", "Why", "Found in (physical stores)", "SHA-256" }, new int[] { 130, 210, 210, 45, 330, 330, 460 });
                Label info = new Label { Dock = DockStyle.Bottom, Height = 96 };
                string whatIf = "";
                Button rerouteDetails = new Button { Text = "Cross-sign details: what this block cuts off and what gets rerouted...", Dock = DockStyle.Bottom, Height = 28 };
                rerouteDetails.Click += delegate { ShowText("If you block this — cross-signs", whatIf.Length > 0 ? whatIf : "Nothing new to block, or the scan is not ready."); };
                CheckBox includeProtected = new CheckBox { Dock = DockStyle.Bottom, Height = 24, Text = "Also block PROTECTED certificates (trusted categories like Windows essentials need them)", ForeColor = Color.Firebrick };
                CheckBox keep = new CheckBox { Dock = DockStyle.Bottom, Height = 26, Checked = keepDefault && ruleGroups.Count > 0, Enabled = ruleGroups.Count > 0,
                    Text = "Keep " + (ruleGroups.Count > 1 ? "these " + ruleGroups.Count + " groups" : "this group") + " blocked: block new matches as soon as Windows adds them" };
                Button go = new Button { Dock = DockStyle.Bottom, Height = 32 };
                Button cancel = new Button { Text = "Cancel", Dock = DockStyle.Bottom, Height = 30, DialogResult = DialogResult.Cancel };
                List<BlockItem> plan = null;
                AllowedSet allowedSet = AllowedList.Load();
                Action refreshPlan = delegate
                {
                    X509Location scope = machine.Checked ? X509Location.LocalMachine : X509Location.CurrentUser;
                    plan = BlockEngine.Plan(snapshot, chosen, reason, scope);
                    grid.BeginUpdate(); grid.Items.Clear();
                    foreach (BlockItem item in plan.OrderBy(i => i.AlreadyBlocked).ThenBy(i => i.Certificate.SubjectShortName, StringComparer.OrdinalIgnoreCase))
                    {
                        CertificateRecord c = item.Certificate;
                        string guard = TrustCategories.ProtectedBy(c, snapshot);
                        string action = item.AlreadyBlocked ? "already blocked" : allowedSet.Covers(c) ? "SKIP: on your never-block list" : guard != null && !includeProtected.Checked ? "SKIP: protected (" + guard + ")" : guard != null ? "add — PROTECTED (" + guard + ")" : "add to Disallowed";
                        ListViewItem row = new ListViewItem(new string[] { action, c.SubjectShortName, c.IssuerShortName,
                            c.SubjectCountry ?? "—", item.Reason, c.FoundInText, c.Sha256 });
                        if (item.AlreadyBlocked) row.ForeColor = SystemColors.GrayText; else if (guard != null) row.ForeColor = Color.DarkGoldenrod;
                        grid.Items.Add(row);
                    }
                    grid.EndUpdate();
                    plan = plan.Where(i => i.AlreadyBlocked || ((includeProtected.Checked || TrustCategories.ProtectedBy(i.Certificate, snapshot) == null) && !allowedSet.Covers(i.Certificate))).ToList();
                    int add = plan.Count(i => !i.AlreadyBlocked), roots = plan.Count(i => !i.AlreadyBlocked && i.Certificate.FoundIn.Any(p => p.IndexOf("\\Root\\", StringComparison.OrdinalIgnoreCase) >= 0));
                    go.Text = add == 0 ? "Nothing to block" : "Block " + add + " certificate" + (add == 1 ? "" : "s");
                    go.Enabled = add > 0 || keep.Checked;
                    if (add == 0 && keep.Checked) go.Text = "Save rule";
                    int skippedProtected = grid.Items.Cast<ListViewItem>().Count(row => row.Text.StartsWith("SKIP: protected", StringComparison.Ordinal));
                    int skippedNever = grid.Items.Cast<ListViewItem>().Count(row => row.Text.StartsWith("SKIP: on your never-block", StringComparison.Ordinal));
                    info.Text = "Dry-run preview: " + add + " certificate" + (add == 1 ? "" : "s") + " would be blocked (" + roots + " trusted root" + (roots == 1 ? "" : "s") + "). " +
                        skippedProtected + " protected Windows / HTTPS essential" + (skippedProtected == 1 ? "" : "s") + " skipped. " +
                        skippedNever + " on the never-block list skipped. " + (plan.Count - add) + " already blocked.\r\n" +
                        "Nothing is deleted. Undo last change puts this batch back. Certificates sharing a key with a chosen one are included.";
                    string whatIfLine;
                    whatIf = RerouteWhatIf(plan.Where(i => !i.AlreadyBlocked).Select(i => i.Certificate), out whatIfLine);
                    if (whatIfLine.Length > 0) info.Text += "\r\n" + whatIfLine;
                };
                user.CheckedChanged += delegate { refreshPlan(); };
                keep.CheckedChanged += delegate { refreshPlan(); };
                includeProtected.CheckedChanged += delegate { refreshPlan(); };
                refreshPlan();
                go.Click += delegate
                {
                    X509Location scope = machine.Checked ? X509Location.LocalMachine : X509Location.CurrentUser;
                    List<BlockLogRow> rows;
                    try
                    {
                        rows = BlockEngine.Block(plan.Where(i => !i.AlreadyBlocked), scope, label);
                        if (keep.Checked && ruleGroups.Count > 0)
                        {
                            foreach (GroupNode ruleGroup in ruleGroups) BlockRules.Add(ruleGroup.Key, ruleGroup.Label, scope);
                            if (!autoScanToggle.Checked) { autoScanToggle.Checked = true; historyTimer.Start(); }
                        }
                    }
                    catch (Exception ex) { ShowText("Block failed", ex.GetType().Name + ": " + ex.Message + "\r\n\r\nNo log row means no change was made."); return; }
                    dialog.DialogResult = DialogResult.OK; dialog.Close();
                    ShowText("Block result", Report(rows));
                    StartScan();
                };
                dialog.Controls.Add(grid); dialog.Controls.Add(scopePanel); dialog.Controls.Add(info); dialog.Controls.Add(rerouteDetails); dialog.Controls.Add(includeProtected); dialog.Controls.Add(keep); dialog.Controls.Add(go); dialog.Controls.Add(cancel);
                dialog.CancelButton = cancel;
                dialog.ShowDialog(this);
            }
        }

        private void UndoLastBlock()
        {
            string batch = BlockEngine.LastBatch();
            if (batch == null) { Say("Nothing to undo: no block made by kisib is on record."); return; }
            List<BlockLogRow> rows = BlockEngine.ReadLog().Where(r => r.Batch == batch && r.Action == "block" && r.Result == "added").ToList();
            if (rows.Count == 0) { Say("Nothing to undo: the last batch has no added certificates."); return; }
            X509Location scope = (X509Location)Enum.Parse(typeof(X509Location), rows[0].Scope);
            if (scope == X509Location.LocalMachine && !BlockEngine.IsElevated()) { Say("That block was made for the whole PC. Run kisib as administrator to undo it."); return; }
            List<BlockLogRow> result;
            try { result = BlockEngine.Unblock(rows.Select(r => r.Sha256), scope, "undo " + batch); }
            catch (Exception ex) { Say("Undo failed: " + ex.Message); return; }
            int removed = result.Count(r => r.Result == "removed");
            Say("Undid last change: " + removed + " certificate" + (removed == 1 ? "" : "s") + " unblocked (" + rows[0].Group + ").");
            StartScan();
        }

        private void RestoreHeal()
        {
            if (snapshot == null) { Say("Wait for the scan to finish, then Restore / Heal."); return; }
            List<string> parts = new List<string>();
            List<CertificateRecord> caught = RuleRunner.CaughtProtected(snapshot);
            int removed = 0;
            if (caught.Count > 0)
            {
                foreach (X509Location scope in Elevation.IsElevated ? new X509Location[] { X509Location.CurrentUser, X509Location.LocalMachine } : new X509Location[] { X509Location.CurrentUser })
                    try { removed += BlockEngine.UnblockAny(caught, scope, "Restore / Heal: Windows and HTTPS essentials").Count(r => r.Result == "removed"); }
                    catch (Exception ex) { parts.Add(ex.Message); }
            }
            if (removed > 0) parts.Add("Unblocked " + removed + " Windows / HTTPS essential" + (removed == 1 ? "" : "s") + ".");
            try { parts.Add(RunRepair("essentials")); } catch (Exception ex) { parts.Add("Windows essentials: " + ex.Message); }
            try { parts.Add(RunRepair("online")); } catch (Exception ex) { parts.Add("Get online: " + ex.Message); }
            if (parts.Count == 0) parts.Add("Nothing to heal: Windows and HTTPS roots already look fine.");
            Say(String.Join(" ", parts.Where(p => p != null && p.Length > 0).ToArray()));
            StartScan();
        }

        private void UnblockSelectedCertificate()
        {
            CertificateRecord cert = SelectedCertificate();
            if (cert == null) { ShowText("Unblock certificate", "Select a certificate in the list first."); return; }
            UnblockCertificates(new List<CertificateRecord> { cert }, "unblock selected");
        }

        // A manual unblock always wins: out of Disallowed (whoever put it there) and onto the never-block list,
        // with its key twins, so a bloc rule can't put it back.
        internal void UnblockCertificates(List<CertificateRecord> certs, string reason)
        {
            List<CertificateRecord> all = WithTwins(certs);
            if (snapshot != null) all = all.Where(c => snapshot.IsBlocked(c) || certs.Contains(c)).ToList();
            if (all.Count == 0) { Say("Nothing to unblock."); return; }
            string label = certs.Count == 1 ? certs[0].SubjectShortName : certs.Count + " certificates";
            string result = LiftForGood(all, reason, "unblocked by hand");
            Say("Unblocked " + label + " for good. " + result);
            StartScan();
        }

        // Unblock a whole bloc or continent: drop its rule and lift what kisib blocked for it.
        // Certificates also in another bloc that is still kept blocked stay blocked; so do ones blocked before kisib.
        internal void UnblockGroups(List<GroupNode> chosen)
        {
            if (snapshot == null || groups == null || chosen.Count == 0) return;
            string label = String.Join(" + ", chosen.Select(g => g.Label).ToArray());
            HashSet<string> chosenKeys = new HashSet<string>(chosen.Select(g => g.Key), StringComparer.Ordinal);
            List<BlockRule> rules = BlockRules.Read();
            List<BlockRule> remaining = rules.Where(r => !chosenKeys.Contains(r.GroupKey)).ToList();
            int dropped = rules.Count - remaining.Count;
            try { if (dropped > 0) BlockRules.Save(remaining); } catch (Exception ex) { Say("Could not change the rules file: " + ex.Message); return; }
            HashSet<string> keep = new HashSet<string>(StringComparer.Ordinal);
            List<string> keptBy = new List<string>();
            foreach (BlockRule r in remaining)
            {
                GroupNode g = groups.All.FirstOrDefault(x => x.Key == r.GroupKey);
                if (g != null) { keep.UnionWith(g.Members); keptBy.Add(g.Label); }
            }
            HashSet<string> members = new HashSet<string>(chosen.SelectMany(g => g.Members), StringComparer.Ordinal);
            List<CertificateRecord> candidates = WithTwins(members.Select(id => snapshot.Certificates[id])).Where(snapshot.IsBlocked).ToList();
            List<string> guardNotes = new List<string>();
            // Yours to lift: what kisib blocked, and anything in your own account's Untrusted Certificates
            // (Windows ships nothing there; an older copy of kisib or another tool put it in).
            Func<CertificateRecord, bool> mine = c => snapshot.KisibBlockedSha1.Contains(c.Sha1) || c.FoundIn.Any(p => p.StartsWith("CURRENT_USER\\Disallowed\\", StringComparison.OrdinalIgnoreCase) &&
                !p.EndsWith(".LocalMachine", StringComparison.OrdinalIgnoreCase) && p.IndexOf("GroupPolicy", StringComparison.OrdinalIgnoreCase) < 0);
            List<CertificateRecord> lift = Guarded(candidates.Where(c => !keep.Contains(c.Identity) && mine(c)), guardNotes);
            int stayOther = candidates.Count(c => keep.Contains(c.Identity));
            int stayBefore = candidates.Count(c => !keep.Contains(c.Identity) && !mine(c));
            int removed = 0, errors = 0;
            List<string> problems = new List<string>();
            foreach (X509Location scope in Elevation.IsElevated ? new X509Location[] { X509Location.CurrentUser, X509Location.LocalMachine } : new X509Location[] { X509Location.CurrentUser })
            {
                try
                {
                    List<BlockLogRow> rows = BlockEngine.UnblockAny(lift, scope, "unblock " + label);
                    removed += rows.Count(r => r.Result == "removed");
                    errors += rows.Count(r => r.Result.StartsWith("error", StringComparison.Ordinal));
                }
                catch (Exception ex) { problems.Add(ex.Message); }
            }
            List<string> parts = new List<string> { "Unblocked " + label + (dropped > 0 ? " and dropped its rule" : "") + ": " + removed + " certificate" + (removed == 1 ? "" : "s") + " lifted." };
            if (stayOther > 0) parts.Add(stayOther + " stay blocked because they are also in " + String.Join(", ", keptBy.Distinct().ToArray()) + ".");
            if (stayBefore > 0) parts.Add(stayBefore + " were blocked before kisib and stay (unblock them by hand if you want).");
            parts.AddRange(guardNotes);
            if (!Elevation.IsElevated && lift.Any(c => c.FoundIn.Any(f => f.StartsWith("LOCAL_MACHINE\\Disallowed", StringComparison.OrdinalIgnoreCase))))
                parts.Add("Whole-PC blocks need kisib run as administrator to lift.");
            if (errors > 0) parts.Add(errors + " could not be changed (Block history has why).");
            parts.AddRange(problems);
            Say(String.Join(" ", parts.ToArray()));
            StartScan();
        }

        private void ShowBlockHistory()
        {
            string path = BlockEngine.LogPath;
            string text;
            try { text = File.Exists(path) ? File.ReadAllText(path) : "No blocks yet."; }
            catch (IOException ex) { text = ex.Message; }
            ShowText("Block history — " + path, text);
        }

        private static string Report(List<BlockLogRow> rows)
        {
            StringBuilder text = new StringBuilder();
            foreach (IGrouping<string, BlockLogRow> outcome in rows.GroupBy(r => r.Result.StartsWith("error") ? "error" : r.Result))
                text.AppendLine(outcome.Count() + "  " + outcome.Key);
            text.AppendLine();
            foreach (BlockLogRow r in rows) text.AppendLine(r.Action + "  " + r.Scope + "  " + r.Result + "  " + r.Subject + "  " + r.Sha256);
            text.AppendLine(); text.AppendLine("Logged to " + BlockEngine.LogPath + ". The tree refreshes after this window.");
            return text.ToString();
        }
    }
}
