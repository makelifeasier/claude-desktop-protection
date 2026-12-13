using System;
using System.Drawing;
using System.Windows.Forms;

internal sealed class PanelView : Form
{
    public readonly Button OpenButton;
    public readonly Button QuitButton;
    public readonly Button SettingsButton, InstallButton, MigrateButton, EnableButton, DisableButton, BrowserButton, RelayButton;
    public readonly Label StatusLabel;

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
        Label descriptionLabel = new Label();
        TableLayoutPanel buttonRow = new TableLayoutPanel();
        OpenButton = new Button();
        QuitButton = new Button();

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

        QuitButton.Dock = DockStyle.Fill;
        QuitButton.Margin = new Padding(6, 0, 0, 0);
        QuitButton.Font = buttonFont;
        QuitButton.Text = "完全退出";
        QuitButton.TabIndex = 1;
        QuitButton.FlatStyle = FlatStyle.Flat;
        QuitButton.UseVisualStyleBackColor = false;
        QuitButton.BackColor = secondaryBtnBack;
        QuitButton.ForeColor = secondaryBtnText;
        QuitButton.FlatAppearance.BorderSize = 1;
        QuitButton.FlatAppearance.BorderColor = secondaryBtnBorder;
        QuitButton.FlatAppearance.MouseOverBackColor = secondaryBtnHover;
        QuitButton.FlatAppearance.MouseDownBackColor = secondaryBtnDown;

        buttonRow.Location = new Point(20, 208);
        buttonRow.Size = new Size(336, 204);
        buttonRow.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
        buttonRow.ColumnCount = 2;
        buttonRow.RowCount = 5;
        buttonRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        buttonRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50F));
        for(int i=0;i<5;i++) buttonRow.RowStyles.Add(new RowStyle(SizeType.Percent,20F));
        buttonRow.BackColor = Color.Transparent;
        buttonRow.Controls.Add(OpenButton, 0, 0);
        buttonRow.Controls.Add(QuitButton, 1, 4);
        Func<string,int,int,Button> add = (text,x,y) => {
            var button = new Button { Text=text, Dock=DockStyle.Fill, Font=buttonFont, FlatStyle=FlatStyle.System,
                Margin=new Padding(x==0?0:6,4,x==0?6:0,0) };
            buttonRow.Controls.Add(button,x,y);
            return button;
        };
        BrowserButton=add("专用 Firefox",1,0);
        RelayButton=add("启动保护中继",0,1);
        EnableButton=add("启用或修复保护",1,1);
        SettingsButton=add("配置线路",0,2);
        InstallButton=add("安装 Firefox",1,2);
        MigrateButton=add("迁移旧版",0,3);
        DisableButton=add("停用保护",1,3);

        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(376, 430);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = true;
        ShowIcon = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = windowBack;
        ForeColor = primaryText;
        Font = bodyFont;
        Text = "Claude Desktop Protection";
        AcceptButton = OpenButton;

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

