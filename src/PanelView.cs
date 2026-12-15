using System;
using System.Drawing;
using System.Windows.Forms;

internal sealed class PanelView : Form
{
    public readonly Button OpenButton;
    public ToolStripMenuItem MigrateItem, RepairItem, FirefoxDetailsItem, ExitLauncherItem;
    public readonly Button QuitButton;
    public readonly Button SettingsButton, EnableButton, DisableButton, BrowserButton;
    public readonly Label StatusLabel;
    private readonly Label descriptionLabel;
    private readonly TableLayoutPanel buttonRow = new TableLayoutPanel();

    // Keep the panel itself active while actions are temporarily unavailable.
    public void SetBusy(bool busy) { buttonRow.Enabled = !busy; }

    public void ShowMaintenance(PanelMaintenance state)
    {
        descriptionLabel.Text = state.Hint;
        bool installed = state.Browser == PanelMaintenance.BrowserState.Installed;
        BrowserButton.Text = installed ? "打开专用 Firefox" : state.ButtonText;
        BrowserButton.AccessibleDescription = state.Hint;
        // Open.ps1 waits for the monitor, then verifies the live route before launch.
        BrowserButton.Enabled = !installed || state.HasProtection;
        OpenButton.Enabled = state.HasProtection;
        EnableButton.Text = state.HasProtection ? "连接保护线路" : "启用保护";
        DisableButton.Enabled = state.HasProtection || state.PendingRestore;
        FirefoxDetailsItem.Visible = installed;
    }

    private readonly Font titleFont;
    private readonly Font captionFont;
    private readonly Font statusFont;
    private readonly Font bodyFont;
    private readonly Font buttonFont;
    private readonly Color cardBorderColor;

    public PanelView()
    {
        bool highContrast = SystemInformation.HighContrast;

        Color windowBack = highContrast ? SystemColors.Window : Color.FromArgb(243, 244, 246);
        Color cardBack = highContrast ? SystemColors.Window : Color.White;
        cardBorderColor = highContrast ? SystemColors.WindowFrame : Color.FromArgb(224, 228, 234);
        Color primaryText = highContrast ? SystemColors.WindowText : Color.FromArgb(26, 26, 26);
        Color secondaryText = highContrast ? SystemColors.WindowText : Color.FromArgb(75, 85, 99);
        Color accentBack = highContrast ? SystemColors.Highlight : Color.FromArgb(0, 103, 192);
        Color accentText = highContrast ? SystemColors.HighlightText : Color.White;
        Color accentHover = highContrast ? SystemColors.Highlight : Color.FromArgb(0, 90, 170);
        Color accentDown = highContrast ? SystemColors.Highlight : Color.FromArgb(0, 78, 148);
        Color secondaryBtnBack = highContrast ? SystemColors.Control : Color.White;
        Color secondaryBtnText = highContrast ? SystemColors.ControlText : Color.FromArgb(26, 26, 26);
        Color secondaryBtnBorder = highContrast ? SystemColors.WindowFrame : Color.FromArgb(204, 208, 214);
        Color secondaryBtnHover = highContrast ? SystemColors.ControlLight : Color.FromArgb(245, 246, 248);
        Color secondaryBtnDown = highContrast ? SystemColors.ControlDark : Color.FromArgb(234, 236, 240);

        titleFont = new Font("Segoe UI", 14.5F, FontStyle.Bold, GraphicsUnit.Point);
        captionFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Regular, GraphicsUnit.Point);
        statusFont = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold, GraphicsUnit.Point);
        bodyFont = new Font("Microsoft YaHei UI", 8.75F, FontStyle.Regular, GraphicsUnit.Point);
        buttonFont = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Regular, GraphicsUnit.Point);

        Label titleLabel = new Label();
        Panel statusCard = new Panel();
        Label statusCaptionLabel = new Label();
        StatusLabel = new Label();
        descriptionLabel = new Label();
        OpenButton = new Button();

        SuspendLayout();
        statusCard.SuspendLayout();
        buttonRow.SuspendLayout();

        titleLabel.AutoSize = false;
        titleLabel.Location = new Point(20, 18);
        titleLabel.Size = new Size(336, 32);
        titleLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        titleLabel.Font = titleFont;
        titleLabel.ForeColor = primaryText;
        titleLabel.BackColor = Color.Transparent;
        titleLabel.TextAlign = ContentAlignment.MiddleLeft;
        titleLabel.Text = "Claude Desktop";

        statusCaptionLabel.AutoSize = false;
        statusCaptionLabel.Location = new Point(16, 12);
        statusCaptionLabel.Size = new Size(304, 20);
        statusCaptionLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        statusCaptionLabel.Font = captionFont;
        statusCaptionLabel.ForeColor = secondaryText;
        statusCaptionLabel.BackColor = Color.Transparent;
        statusCaptionLabel.TextAlign = ContentAlignment.MiddleLeft;
        statusCaptionLabel.Text = "最近检查";

        StatusLabel.AutoSize = false;
        StatusLabel.AutoEllipsis = true;
        StatusLabel.Location = new Point(16, 36);
        StatusLabel.Size = new Size(304, 44);
        StatusLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        StatusLabel.Font = statusFont;
        StatusLabel.ForeColor = primaryText;
        StatusLabel.BackColor = Color.Transparent;
        StatusLabel.TextAlign = ContentAlignment.TopLeft;
        StatusLabel.Text = "正在检查…";

        statusCard.Location = new Point(20, 58);
        statusCard.Size = new Size(336, 92);
        statusCard.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        statusCard.BackColor = cardBack;
        statusCard.BorderStyle = BorderStyle.None;
        statusCard.Paint += OnStatusCardPaint;
        statusCard.Controls.Add(statusCaptionLabel);
        statusCard.Controls.Add(StatusLabel);

        descriptionLabel.AutoSize = false;
        descriptionLabel.Location = new Point(20, 160);
        descriptionLabel.Size = new Size(336, 38);
        descriptionLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        descriptionLabel.Font = bodyFont;
        descriptionLabel.ForeColor = secondaryText;
        descriptionLabel.BackColor = Color.Transparent;
        descriptionLabel.TextAlign = ContentAlignment.TopLeft;
        descriptionLabel.Text = "首次使用请配置线路，再启用保护。网页分派需另装专用 Firefox。";

        OpenButton.Dock = DockStyle.Fill;
        OpenButton.Margin = new Padding(0, 0, 6, 0);
        OpenButton.Font = buttonFont;
        OpenButton.Text = "打开 Claude";
        OpenButton.TabIndex = 0;
        OpenButton.FlatStyle = FlatStyle.Flat;
        OpenButton.UseVisualStyleBackColor = false;
        OpenButton.BackColor = accentBack;
        OpenButton.ForeColor = accentText;
        OpenButton.FlatAppearance.BorderSize = highContrast ? 1 : 0;
        OpenButton.FlatAppearance.BorderColor = highContrast ? SystemColors.WindowText : accentBack;
        OpenButton.FlatAppearance.MouseOverBackColor = accentHover;
        OpenButton.FlatAppearance.MouseDownBackColor = accentDown;

        buttonRow.Location = new Point(20, 208);
        buttonRow.Size = new Size(336, 164);
        buttonRow.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
        buttonRow.ColumnCount = 2;
        buttonRow.RowCount = 4;
        buttonRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        buttonRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        for(int i=0;i<buttonRow.RowCount;i++) buttonRow.RowStyles.Add(new RowStyle(SizeType.Percent,100F/buttonRow.RowCount));
        buttonRow.BackColor = Color.Transparent;
        buttonRow.Controls.Add(OpenButton, 0, 0);
        Func<string,int,int,Button> add = (text,x,y) => {
            var button = new Button { Text=text, Dock=DockStyle.Fill, Font=buttonFont, FlatStyle=FlatStyle.System,
                Margin=new Padding(x==0?0:6,4,x==0?6:0,0) };
            buttonRow.Controls.Add(button,x,y);
            return button;
        };
        BrowserButton=add("打开专用 Firefox",1,0);
        EnableButton=add("启用保护",0,1);
        SettingsButton=add("配置线路",1,1);
        DisableButton=add("停用保护",0,2);
        var moreButton=add("更多操作",1,2);
        var moreMenu=new ContextMenuStrip();
        FirefoxDetailsItem=(ToolStripMenuItem)moreMenu.Items.Add("专用 Firefox 安装详情");
        RepairItem=(ToolStripMenuItem)moreMenu.Items.Add("修复保护规则");
        MigrateItem=(ToolStripMenuItem)moreMenu.Items.Add("从旧版迁移");
        ExitLauncherItem=(ToolStripMenuItem)moreMenu.Items.Add("退出启动器");
        QuitButton=add("一键退出全部",0,3);
        buttonRow.SetColumnSpan(QuitButton,2);
        QuitButton.Margin=new Padding(0,4,0,0);
        QuitButton.AccessibleDescription="关闭 Claude、Cowork、专用 Firefox 和中继，保留启动器、托盘和网络限制。";
        moreButton.ContextMenuStrip=moreMenu;
        moreButton.Click += (sender,args) => moreMenu.Show(moreButton,0,moreButton.Height);
        moreButton.Disposed += (sender,args) => moreMenu.Dispose();

        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(376, 391);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = true;
        ShowIcon = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = windowBack;
        ForeColor = primaryText;
        Font = bodyFont;
        Text = "Claude Desktop Protection";

        Controls.Add(titleLabel);
        Controls.Add(statusCard);
        Controls.Add(descriptionLabel);
        Controls.Add(buttonRow);

        buttonRow.ResumeLayout(false);
        statusCard.ResumeLayout(false);
        ResumeLayout(false);
        PerformLayout();
    }

    private void OnStatusCardPaint(object sender, PaintEventArgs e)
    {
        Control card = (Control)sender;
        using (Pen pen = new Pen(cardBorderColor, 1F))
        {
            e.Graphics.DrawRectangle(pen, 0, 0, card.ClientSize.Width - 1, card.ClientSize.Height - 1);
        }
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            titleFont.Dispose();
            captionFont.Dispose();
            statusFont.Dispose();
            bodyFont.Dispose();
            buttonFont.Dispose();
        }
    }
}

