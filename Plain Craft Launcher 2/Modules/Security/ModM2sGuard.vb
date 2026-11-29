' ============================================================================
'  ModM2sGuard —— Minecraft2Shell (FreeType Ins_SHZ 越界写) 防御模块
'
'  背景：2026-11-22 公开的 minecraft2shell 利用服务器资源包内的特制 TrueType
'  字体，在 FreeType 的 Truetype 字节码解释器 Ins_SHZ 处触发原生越界写，
'  进而劫持控制流执行任意命令。攻击仅需玩家接受一次资源包。
'
'  本模块提供三层本地防线，全部只做静态解析，不加载也不渲染任何字体：
'    1. M2sScanFont      —— 单字体 hinting 字节码画像
'    2. M2sScanPack      —— 资源包 / 整合包 / 目录扫描聚合
'    3. M2sAuditLibs     —— 版本依赖体检，识别未修复的 lwjgl-freetype
'
'  依赖：System.IO.Compression、Newtonsoft.Json（PCL 已自带）。
'  字段偏移依据 OpenType 规范：
'    maxp v1.0  numGlyphs@4 maxZones@14 maxStorage@18 maxFunctionDefs@20
'               maxInstructionDefs@22 maxStackElements@24
'               maxSizeOfInstructions@26 maxComponentElements@28
'    glyf 简单字形  numberOfContours@0 bbox@2..9 endPts@10.. instructionLength@10+2*n
'    glyf 复合字形  WE_HAVE_INSTRUCTIONS(0x0100) 后跟 instructionLength
' ============================================================================

Imports System.IO
Imports System.IO.Compression
Imports System.Text

''' <summary>
''' Minecraft2Shell 防御。所有函数为纯静态解析，不执行字体字节码。
''' </summary>
Public Module ModM2sGuard

    ' ---- 单次扫描预算，防止 zip 炸弹拖死启动器 ----
    Private Const BudgetMaxEntryBytes As Long = 32L * 1024 * 1024      ' 单个字体 32 MB
    Private Const BudgetMaxTotalBytes As Long = 256L * 1024 * 1024     ' 单包累计 256 MB
    Private Const BudgetMaxEntries As Integer = 4096

    ' ---- TrueType 指令码 ----
    Private Const OpNPUSHB As Byte = &H40
    Private Const OpNPUSHW As Byte = &H41
    Private Const OpPUSHB As Byte = &HB0
    Private Const OpPUSHW As Byte = &HB8
    Private Const OpIDEF As Byte = &H89
    Private Const OpSHZ As Byte = &H36          ' SHZ[a]
    Private Const OpSHPIX As Byte = &H38

    ''' <summary>安全基线：FreeType 2.15.0 起包含该缺陷的修复。</summary>
    Public Const M2sSafeFreeTypeVersion As String = "2.15.0"

    ' ========================================================================
    '  数据结构
    ' ========================================================================

    Public Enum M2sSeverity
        Clean = 0
        Suspicious = 1
        Dangerous = 2
        Malicious = 3
    End Enum

    Public Enum M2sLibState
        Safe = 0
        Unsafe = 1
        Unknown = 2
    End Enum

    Public Class M2sFontFinding
        Public Property Name As String = ""
        Public Property Size As Long
        Public Property Parsed As Boolean
        Public Property FailReason As String = ""

        ' ---- maxp ----
        Public Property NumGlyphs As Integer
        Public Property MaxZones As Integer
        Public Property MaxStorage As Integer
        Public Property MaxFunctionDefs As Integer
        Public Property MaxInstructionDefs As Integer
        Public Property MaxStackElements As Integer
        Public Property MaxSizeOfInstructions As Integer

        ' ---- 指令字节 ----
        Public Property FpgmBytes As Integer
        Public Property PrepBytes As Integer
        Public Property GlyphsWithInstructions As Integer
        Public Property GlyfInstructionBytes As Integer
        Public Property CompositeWithInstructions As Integer
        Public Property HasSourceHintingProgram As Boolean     ' fpgm/prep 里出现 IDEF opcode
        Public Property UsesZoneShift As Boolean               ' SHZ / SHPIX

        Public Property RiskScore As Integer
        Public Property Severity As M2sSeverity
        Public Property Reasons As New List(Of String)

        ''' <summary>只有危险及以上才建议阻断，Suspicious 仅作提示。</summary>
        Public ReadOnly Property IsBlocking As Boolean
            Get
                Return Severity >= M2sSeverity.Dangerous
            End Get
        End Property

        Public Function Describe() As String
            Dim sb As New StringBuilder()
            sb.AppendLine($"字体：{Name}（{Size} 字节）")
            If Not Parsed Then
                sb.AppendLine($"  解析失败：{FailReason}")
                Return sb.ToString()
            End If
            sb.AppendLine($"  风险分 {RiskScore} → {Severity}")
            sb.AppendLine($"  字形 {NumGlyphs}，maxStack={MaxStackElements}，maxStorage={MaxStorage}，" &
                          $"maxInstructionDefs={MaxInstructionDefs}，maxZones={MaxZones}")
            sb.AppendLine($"  fpgm={FpgmBytes}B，prep={PrepBytes}B，字形指令 {GlyphsWithInstructions} 个 / {GlyfInstructionBytes}B" &
                          $"（其中复合字形 {CompositeWithInstructions} 个）")
            For Each R In Reasons
                sb.AppendLine($"  · {R}")
            Next
            Return sb.ToString()
        End Function
    End Class

    Public Class M2sPackReport
        Public Property Path As String = ""
        Public Property FontCount As Integer
        Public Property ScannedCount As Integer
        Public Property Findings As New List(Of M2sFontFinding)
        Public Property VariantBurst As Boolean              ' 大量同尺寸字体变体
        Public Property MaxSeverity As M2sSeverity
        Public Property ErrorMessage As String = ""
        Public Property Truncated As Boolean                 ' 触发预算被截断

        ''' <summary>仅由危险级别触发；变体轰炸只加注，不单独拦。</summary>
        Public ReadOnly Property Blocking As Boolean
            Get
                Return MaxSeverity >= M2sSeverity.Dangerous
            End Get
        End Property

        Public Function Describe() As String
            Dim sb As New StringBuilder()
            sb.AppendLine($"资源包：{Path}")
            If ErrorMessage <> "" Then sb.AppendLine($"  扫描异常：{ErrorMessage}")
            sb.AppendLine($"  字体 {FontCount} 个，已解析 {ScannedCount} 个，最高级别 {MaxSeverity}")
            If VariantBurst Then sb.AppendLine("  · 存在大量同尺寸字体变体（利用脚本的堆排布特征，仅供参考）")
            If Truncated Then sb.AppendLine("  · 触发扫描预算，结果不完整")
            For Each F In Findings
                If F.Severity >= M2sSeverity.Suspicious Then sb.AppendLine(F.Describe())
            Next
            Return sb.ToString()
        End Function
    End Class

    Public Class M2sLibAudit
        Public Property State As M2sLibState = M2sLibState.Unknown
        Public Property Coordinate As String = ""
        Public Property NativesJar As String = ""
        Public Property DllVersion As String = ""
        Public Property Message As String = ""

        ''' <summary>仅当确定为安全时为 True；未知一律不算安全。</summary>
        Public ReadOnly Property Safe As Boolean
            Get
                Return State = M2sLibState.Safe
            End Get
        End Property
    End Class

    ' ========================================================================
    '  第一层：单字体 profile
    ' ========================================================================

    ''' <summary>
    ''' 解析一段 sfnt 字体数据，输出 hinting 画像与风险判定。只读表结构，绝不调用 FreeType。
    ''' </summary>
    Public Function M2sScanFont(Data As Byte(), Optional Name As String = "") As M2sFontFinding
        Dim F As New M2sFontFinding With {.Name = Name, .Size = If(Data Is Nothing, 0, Data.Length)}
        If Data Is Nothing OrElse Data.Length < 12 Then
            F.FailReason = "文件过短"
            Return F
        End If

        Try
            Dim Tables = M2sReadTables(Data)
            Dim Maxp As Byte() = Nothing
            If Tables.TryGetValue("maxp", Maxp) Then
                If Maxp.Length < 32 Then
                    Throw New InvalidDataException($"maxp 表长度不足（{Maxp.Length} 字节）")
                End If
                F.NumGlyphs = M2sU16(Maxp, 4)
                F.MaxZones = M2sU16(Maxp, 14)
                F.MaxStorage = M2sU16(Maxp, 18)
                F.MaxFunctionDefs = M2sU16(Maxp, 20)
                F.MaxInstructionDefs = M2sU16(Maxp, 22)
                F.MaxStackElements = M2sU16(Maxp, 24)
                F.MaxSizeOfInstructions = M2sU16(Maxp, 26)
            Else
                Throw New InvalidDataException("缺少 maxp 表")
            End If

            Dim Fpgm As Byte() = Nothing, Prep As Byte() = Nothing
            If Tables.TryGetValue("fpgm", Fpgm) Then F.FpgmBytes = Fpgm.Length
            If Tables.TryGetValue("prep", Prep) Then F.PrepBytes = Prep.Length

            Dim Hist As New Dictionary(Of Byte, Integer)()
            M2sMergeHistogram(Hist, M2sOpcodeHistogram(Fpgm))
            M2sMergeHistogram(Hist, M2sOpcodeHistogram(Prep))
            F.HasSourceHintingProgram = Hist.ContainsKey(OpIDEF) AndAlso Hist(OpIDEF) > 0

            Dim SourceHist As New Dictionary(Of Byte, Integer)(Hist)
            M2sScanGlyfInstructions(Data, Tables, F, Hist)

            ' 字形里的 SHZ / SHPIX 与 fpgm 里的都要计入
            F.UsesZoneShift = M2sHistHas(SourceHist, OpSHZ) OrElse M2sHistHas(Hist, OpSHZ) OrElse
                              M2sHistHas(SourceHist, &H37) OrElse M2sHistHas(Hist, &H37) OrElse
                              M2sHistHas(SourceHist, OpSHPIX) OrElse M2sHistHas(Hist, OpSHPIX)

            F.Parsed = True
            M2sScoreFont(F)

            If Tables.ContainsKey("head") Then
                Dim Head = Tables("head")
                If Head.Length >= 52 Then
                    Dim Lf = (CInt(Head(50)) << 8) Or CInt(Head(51))
                    If Lf <> 0 AndAlso Lf <> 1 Then F.Reasons.Add($"head.indexToLocFormat={Lf} 不是合法值（0 或 1）")
                End If
            End If

        Catch Ex As Exception
            F.Parsed = False
            F.FailReason = Ex.Message
            F.Severity = M2sSeverity.Clean
            F.Reasons.Clear()
        End Try
        Return F
    End Function

    ''' <summary>
    ''' 评分。判据围绕"这个字体的 hinting 结构是否为了做原生内存操控而刻意搭建"，
    ''' 而不是"有没有 hinting"——后者会把 Consolas 这类正常字体全部判死。
    ''' </summary>
    Private Sub M2sScoreFont(F As M2sFontFinding)
        Dim Score As Integer = 0
        Dim G As Integer = F.NumGlyphs

        ' 存在任意 hinting 字节码：只是前提，权重低
        If F.FpgmBytes > 0 OrElse F.PrepBytes > 0 OrElse F.GlyfInstructionBytes > 0 Then
            Score += 10
        End If

        ' A. 字体声明了自定义指令（IDEF 数量）。正常字体恒为 0，PoC 为 1。
        If F.MaxInstructionDefs > 0 Then
            Score += 40
            F.Reasons.Add($"maxInstructionDefs={F.MaxInstructionDefs}，声明了自定义指令语义，可劫持解释器错误分发")
        End If

        ' B. VM 存储区异常膨胀。正常字体几十字节，PoC 用 16384 存 ROP 数据。
        If F.MaxStorage >= 4096 Then
            Score += 25
            F.Reasons.Add($"maxStorage={F.MaxStorage}，为解释器存储区预分配了异常大的空间")
        End If

        ' C. VM 栈异常膨胀。正常字体数千以内，PoC 为 8192。
        If F.MaxStackElements >= 4096 Then
            Score += 25
            F.Reasons.Add($"maxStackElements={F.MaxStackElements}，为解释器 VM 栈预分配了大块空间")
        End If

        ' D. 极小字库配巨型 fpgm
        If F.FpgmBytes >= 1024 AndAlso G > 0 AndAlso G <= 64 Then
            Score += 25
            F.Reasons.Add($"仅 {G} 个字形却携带 {F.FpgmBytes} 字节 fpgm，规模严重失配")
        End If

        ' E. 人均 hinting 体量异常
        If F.FpgmBytes >= 512 AndAlso G > 0 AndAlso F.FpgmBytes \ G >= 200 Then
            Score += 20
            F.Reasons.Add($"fpgm 均摊到每个字形 {F.FpgmBytes \ G} 字节，远超正常字体的共享函数规模")
        End If

        ' F. 声明的最大指令长度与实际指令总量矛盾
        If F.MaxSizeOfInstructions >= 1024 AndAlso F.GlyfInstructionBytes < F.MaxSizeOfInstructions \ 4 Then
            Score += 10
            F.Reasons.Add($"maxSizeOfInstructions={F.MaxSizeOfInstructions} 与实际字形指令 {F.GlyfInstructionBytes} 字节不匹配")
        End If

        If F.MaxZones > 2 Then
            Score += 10
            F.Reasons.Add($"maxZones={F.MaxZones} 超出规范上限 2")
        End If

        If Score > 100 Then Score = 100
        F.RiskScore = Score
        Select Case True
            Case Score >= 100 : F.Severity = M2sSeverity.Malicious
            Case Score >= 50 : F.Severity = M2sSeverity.Dangerous
            Case Score >= 15 : F.Severity = M2sSeverity.Suspicious
            Case Else : F.Severity = M2sSeverity.Clean
        End Select

        If F.Severity = M2sSeverity.Clean AndAlso F.Reasons.Count > 0 AndAlso
           (F.FpgmBytes > 0 OrElse F.PrepBytes > 0 OrElse F.GlyfInstructionBytes > 0) Then
            F.Reasons.Clear()
            F.Reasons.Add("携带常规 hinting 字节码，未发现与本漏洞利用结构相符的特征")
        End If
    End Sub

    ' ========================================================================
    '  第二层：资源包 / 整合包 / 目录扫描
    ' ========================================================================

    ''' <summary>扫描一个压缩包（资源包、材质包、整合包均可）。</summary>
    Public Function M2sScanPack(ZipPath As String) As M2sPackReport
        Dim R As New M2sPackReport With {.Path = ZipPath}
        Try
            Using Zs As Stream = File.OpenRead(ZipPath)
                Using Za As New ZipArchive(Zs, ZipArchiveMode.Read)
                    Dim Fonts As New List(Of ZipArchiveEntry)()
                    For Each E In Za.Entries
                        If Fonts.Count >= BudgetMaxEntries Then
                            R.Truncated = True
                            Exit For
                        End If
                        If M2sIsFontName(E.FullName) Then Fonts.Add(E)
                    Next
                    R.FontCount = Fonts.Count
                    If Fonts.Count = 0 Then Return R

                    Dim Sizes As New Dictionary(Of Long, Integer)()
                    Dim Total As Long = 0
                    For Each E In Fonts
                        If Total >= BudgetMaxTotalBytes Then
                            R.Truncated = True
                            Exit For
                        End If
                        Try
                            Using S As Stream = E.Open()
                                Using Ms As New MemoryStream()
                                    Dim Buf(65535) As Byte
                                    Dim ReadLen As Integer
                                    Do
                                        ReadLen = S.Read(Buf, 0, Buf.Length)
                                        If ReadLen <= 0 Then Exit Do
                                        Total += ReadLen
                                        If Ms.Length + ReadLen > BudgetMaxEntryBytes OrElse Total > BudgetMaxTotalBytes Then
                                            R.Truncated = True
                                            Exit Do
                                        End If
                                        Ms.Write(Buf, 0, ReadLen)
                                    Loop
                                    Dim D = Ms.ToArray()
                                    If D.Length = 0 Then Continue For
                                    Dim F = M2sScanFont(D, E.FullName)
                                    R.Findings.Add(F)
                                    If F.Parsed Then R.ScannedCount += 1
                                    If F.Severity > R.MaxSeverity Then R.MaxSeverity = F.Severity
                                    If Sizes.ContainsKey(D.Length) Then Sizes(D.Length) += 1 Else Sizes(D.Length) = 1
                                End Using
                            End Using
                        Catch Ex As Exception
                            ' 单个条目失败不影响其余条目
                            R.Findings.Add(New M2sFontFinding With {
                                .Name = E.FullName,
                                .Parsed = False,
                                .FailReason = EvtDetail(Ex),
                                .Severity = M2sSeverity.Clean
                            })
                        End Try
                    Next

                    For Each Kv In Sizes
                        If Kv.Value >= 8 Then R.VariantBurst = True
                    Next
                End Using
            End Using
        Catch Ex As Exception
            R.ErrorMessage = EvtDetail(Ex)
        End Try
        Return R
    End Function

    ''' <summary>扫描目录下的资源包与 mod 文件。</summary>
    Public Function M2sScanFolder(Folder As String, Optional MaxFiles As Integer = 256) As List(Of M2sPackReport)
        Dim Result As New List(Of M2sPackReport)()
        If Not Directory.Exists(Folder) Then Return Result
        Try
            Dim Count = 0
            For Each P In Directory.EnumerateFiles(Folder, "*.*", SearchOption.AllDirectories)
                If Count >= MaxFiles Then Exit For
                Dim Ext = IO.Path.GetExtension(P).ToLowerInvariant()
                If Ext = ".zip" OrElse Ext = ".jar" Then
                    Result.Add(M2sScanPack(P))
                    Count += 1
                End If
            Next
        Catch Ex As Exception
            Result.Add(New M2sPackReport With {.Path = Folder, .ErrorMessage = EvtDetail(Ex)})
        End Try
        Return Result
    End Function

    ' ========================================================================
    '  第三层：依赖体检
    ' ========================================================================

    ''' <summary>
    ''' 检查某个版本的 lwjgl-freetype 是否已含修复。
    ''' 约定：<b>只有确证安全才返回 Safe</b>，其余一律 Unknown。
    ''' 传入原始版本 JSON 时，若其中仍带 inheritsFrom（说明未经 PCL 合并），直接返回 Unknown。
    ''' </summary>
    ''' <param name="Arch">本次启动所用 JVM 的架构，x64 或 arm64，决定读取哪一份 native。</param>
    Public Function M2sAuditLibs(JsonText As String, LibrariesRoot As String,
                                 Optional Arch As String = "x64") As M2sLibAudit
        Try
            Dim Root As Newtonsoft.Json.Linq.JObject = Newtonsoft.Json.Linq.JObject.Parse(JsonText)
            ' PCL 用 .ToString() 读取 inheritsFrom，数字与 null 也会被当成父版本标识
            If Root.Property("inheritsFrom") IsNot Nothing Then
                Return New M2sLibAudit With {
                    .State = M2sLibState.Unknown,
                    .Message = "该 JSON 含 inheritsFrom，需传入已合并的 libraries 才能判定"
                }
            End If
            Return M2sAuditLibrariesCore(Root.Item("libraries"), LibrariesRoot, Arch)
        Catch Ex As Exception
            Return New M2sLibAudit With {
                .State = M2sLibState.Unknown,
                .Message = "解析版本 JSON 失败：" & EvtDetail(Ex)
            }
        End Try
    End Function

    ''' <summary>
    ''' 供已完成继承合并的调用方使用：直接传入 libraries 数组。
    ''' PCL 的 McInstance.JsonObject 会合并父版本但仍保留 inheritsFrom 字段，
    ''' 接入时应取合并后的 libraries 传进来，而不是把整份 JSON 丢给 M2sAuditLibs。
    ''' </summary>
    Public Function M2sAuditLibrariesToken(LibsToken As Newtonsoft.Json.Linq.JToken, LibrariesRoot As String,
                                           Optional Arch As String = "x64") As M2sLibAudit
        Try
            Return M2sAuditLibrariesCore(LibsToken, LibrariesRoot, Arch)
        Catch Ex As Exception
            Return New M2sLibAudit With {
                .State = M2sLibState.Unknown,
                .Message = "解析 libraries 失败：" & EvtDetail(Ex)
            }
        End Try
    End Function

    Private Function M2sAuditLibrariesCore(LibsToken As Newtonsoft.Json.Linq.JToken, LibrariesRoot As String,
                                           Arch As String) As M2sLibAudit
        Dim A As New M2sLibAudit()
        Try
            Dim Libs As Newtonsoft.Json.Linq.JArray = TryCast(LibsToken, Newtonsoft.Json.Linq.JArray)
            If Libs Is Nothing Then
                A.State = M2sLibState.Unknown
                A.Message = "版本 JSON 中没有 libraries 数组，无法判定"
                Return A
            End If

            ' ---- 1. 按 rules 过滤，收集所有会被实际加载的 freetype 条目 ----
            Dim NativesEntries As New List(Of Newtonsoft.Json.Linq.JObject)()
            Dim ArtifactEntries As New List(Of Newtonsoft.Json.Linq.JObject)()
            Dim ValidEntries As Integer = 0
            Dim RulesMalformed As Boolean = False
            For Each LibToken As Newtonsoft.Json.Linq.JToken In Libs
                Dim LibObj As Newtonsoft.Json.Linq.JObject = TryCast(LibToken, Newtonsoft.Json.Linq.JObject)
                If LibObj Is Nothing Then Continue For
                Dim NameToken As Newtonsoft.Json.Linq.JToken = LibObj.Item("name")
                ' BakaXL 等会把不存在的项序列化成 null；这里只跳过，不修改调用方传入的 JToken
                If NameToken Is Nothing OrElse NameToken.Type <> Newtonsoft.Json.Linq.JTokenType.String Then Continue For
                Dim Nm As String = NameToken.ToString().Trim()
                If Nm = "" Then Continue For
                ValidEntries += 1

                If Not Nm.StartsWith("org.lwjgl:lwjgl-freetype:", StringComparison.Ordinal) Then Continue For
                Dim RuleMalformedHere As Boolean = False
                Dim Allowed As Boolean = M2sRuleAllows(LibObj.Item("rules"), RuleMalformedHere)
                If RuleMalformedHere Then
                    ' 规则无法解析时不能按"禁用"处理——那会把启动器实际会加载的库排除掉
                    RulesMalformed = True
                    Allowed = True
                End If
                If Not Allowed Then Continue For

                ' 真正加载 DLL 的是带 natives.windows 的条目；纯 Java 绑定不含 dll，只在没有 natives 时才看
                Dim IsNativeCoord As Boolean = Nm.IndexOf(":natives-", StringComparison.Ordinal) >= 0
                If IsNativeCoord Then
                    ' lombok 风格坐标：classifier 直接写进 name，只保留当前平台的
                    Dim Want As String = If(Arch = "arm64", ":natives-windows-arm64", ":natives-windows")
                    If Not Nm.EndsWith(Want, StringComparison.Ordinal) Then Continue For
                    NativesEntries.Add(LibObj)
                ElseIf M2sHasWindowsNatives(LibObj) Then
                    NativesEntries.Add(LibObj)
                Else
                    ArtifactEntries.Add(LibObj)
                End If
            Next

            If ValidEntries = 0 Then
                A.State = M2sLibState.Unknown
                A.Message = "libraries 中没有可识别的条目，无法判定"
                Return A
            End If

            Dim Candidates As List(Of Newtonsoft.Json.Linq.JObject) = NativesEntries

            If Candidates.Count = 0 Then
                If ArtifactEntries.Count > 0 Then
                    A.State = M2sLibState.Unknown
                    A.Message = "只找到不含 native 的 freetype 条目，无法确认实际加载的 DLL"
                    Return A
                End If
                A.State = M2sLibState.Safe
                A.Message = "该版本的 libraries 中没有被规则允许加载的 lwjgl-freetype，不受此漏洞影响"
                Return A
            End If

            ' ---- 2. 逐条评估，任一条不安全即整体不安全 ----
            '    顶层 Coordinate / NativesJar / DllVersion 必须绑定到"决定整体状态"的那一条，
            '    否则会出现"整体 Unsafe，但对外显示的却是 2.15.0"这种自相矛盾的输出。
            Dim AnyUnsafe As Boolean = False
            Dim AnyUnknown As Boolean = False
            Dim Details As New List(Of String)()
            Dim KeyCoord As String = "", KeyJar As String = "", KeyDll As String = ""
            Dim KeyRank As Integer = -1     ' 0 = Safe，1 = Unknown，2 = Unsafe
            For Each LibObj In Candidates
                Dim Coord As String = "", JarPath As String = "", DllVer As String = ""
                Dim St As M2sLibState = M2sEvaluateFreetypeEntry(LibObj, LibrariesRoot, Arch, Coord, JarPath, DllVer)

                Dim Rank As Integer = If(St = M2sLibState.Unsafe, 2, If(St = M2sLibState.Unknown, 1, 0))
                If Rank > KeyRank Then
                    KeyRank = Rank : KeyCoord = Coord : KeyJar = JarPath : KeyDll = DllVer
                End If

                Select Case St
                    Case M2sLibState.Unsafe
                        AnyUnsafe = True
                        Details.Add($"{Coord} → 未修复（dll={If(DllVer, "读取失败")}）")
                    Case M2sLibState.Unknown
                        AnyUnknown = True
                        Details.Add($"{Coord} → 无法确认（本地文件缺失或版本读取失败）")
                    Case Else
                        Details.Add($"{Coord} → 已修复（dll={DllVer}）")
                End Select
            Next

            A.Coordinate = KeyCoord
            A.NativesJar = KeyJar
            A.DllVersion = KeyDll

            If AnyUnsafe Then
                A.State = M2sLibState.Unsafe
            ElseIf AnyUnknown Then
                A.State = M2sLibState.Unknown
            Else
                A.State = M2sLibState.Safe
            End If
            If RulesMalformed AndAlso A.State = M2sLibState.Safe Then
                ' 规则无法解析时无法确定启动器实际会加载哪些条目，不能宣告安全
                A.State = M2sLibState.Unknown
            End If
            A.Message = String.Join("；", Details.ToArray()) &
                        If(RulesMalformed, "；清单中存在无法解析的 rules，无法确认真实加载的库", "")

        Catch Ex As Exception
            A.State = M2sLibState.Unknown
            A.Message = "解析版本 JSON 失败：" & EvtDetail(Ex)
        End Try
        Return A
    End Function

    ''' <summary>
    ''' 复刻 ModMinecraft.McLibGet：目录只取前三段，文件名 = 第 2 段起用 "-" 连接。
    ''' 例：org.lwjgl:lwjgl-freetype:3.3.3:natives-windows
    '''   → org/lwjgl/lwjgl-freetype/3.3.3/lwjgl-freetype-3.3.3-natives-windows.jar
    ''' </summary>
    Private Function M2sMcLibPath(Coord As String) As String
        Dim Parts = Coord.Split(":"c)
        If Parts.Length < 3 Then Return Nothing
        Dim GroupPath As String = Parts(0).Replace("."c, "/"c)
        ' 不依赖 System.Linq，避免旧式 vbproj 未导入 System.Linq 时编译失败
        Dim Tail As New List(Of String)()
        For I = 1 To Parts.Length - 1
            Tail.Add(Parts(I))
        Next
        Dim FileName As String = String.Join("-", Tail.ToArray())
        Return $"{GroupPath}/{Parts(1)}/{Parts(2)}/{FileName}.jar"
    End Function

    ''' <summary>
    ''' classifier 元数据不可用时的兜底路径。复刻 ModMinecraft.vb:1723-1726：
    ''' McLibGet 结果再 Replace(".jar", "-&lt;nativeName&gt;.jar") 并展开 ${arch}。
    ''' </summary>
    Private Function M2sMavenNativePath(Coord As String, ClassifierName As String) As String
        Dim Base As String = M2sMcLibPath(Coord)
        If Base Is Nothing Then Return Nothing
        If Not Base.EndsWith(".jar", StringComparison.Ordinal) Then Return Nothing
        Return Base.Replace(".jar", "-" & ClassifierName & ".jar")
    End Function

    ''' <summary>
    ''' 【首选接入方式】直接对 PCL 已解析好的支持库列表做体检。
    ''' 传入 McLibListGetWithJson(Instance.JsonObject) 的结果即可，路径、classifier、rules
    ''' 全部由 PCL 自己决定，本模块只负责读本地 DLL 的版本，不存在与启动器解析分叉的可能。
    ''' </summary>
    Public Function M2sAuditMcLibEntries(Entries As IEnumerable(Of McLibEntry),
                                         Optional Arch As String = "x64") As M2sLibAudit
        Dim A As New M2sLibAudit()
        Try
            If Entries Is Nothing Then
                A.State = M2sLibState.Unknown
                A.Message = "支持库列表为空，无法判定"
                Return A
            End If

            Dim Valid As Integer = 0
            Dim AnyUnsafe As Boolean = False
            Dim AnyUnknown As Boolean = False
            Dim AnyResolved As Boolean = False
            Dim KeyRank As Integer = -1
            Dim Details As New List(Of String)()

            For Each E In Entries
                If E Is Nothing Then Continue For
                Valid += 1
                Dim Nm As String = If(E.OriginalName, "")
                If Nm = "" Then Continue For
                If Not Nm.StartsWith("org.lwjgl:lwjgl-freetype:", StringComparison.Ordinal) Then Continue For
                If E.LocalPath Is Nothing Then Continue For
                ' 不按后缀筛选：PCL 原样接受 downloads.artifact.path，实际 classpath 里可能是 .zip 等归档名

                ' 互斥架构的 native 都会被 PCL 放进 classpath，但 JVM 只加载与自身架构匹配的那份；
                ' 不匹配且缺失的那条不应把整体拖成 Unknown
                If Nm.EndsWith(":natives-windows-arm64", StringComparison.Ordinal) AndAlso Arch <> "arm64" Then Continue For
                If Nm.EndsWith(":natives-windows", StringComparison.Ordinal) AndAlso Arch = "arm64" Then Continue For

                ' 区分"本来就只是 Java 绑定"与"应该是 native 但读不到"：
                ' 旧式 native 条目 IsNatives=True，现代 classifier 坐标 IsNatives=False 但名字里带 :natives-
                Dim ExpectsDll As Boolean = E.IsNatives OrElse
                                          Nm.IndexOf(":natives-", StringComparison.Ordinal) >= 0

                Dim Ver As String = ""
                Dim BadReason As String = ""
                If Not File.Exists(E.LocalPath) Then
                    BadReason = "本地文件缺失"
                Else
                    Ver = M2sReadFreetypeDllVersion(E.LocalPath, Arch)
                    If Ver = "" AndAlso ExpectsDll Then BadReason = "解不出 freetype.dll"
                End If

                Dim Rank As Integer
                If BadReason <> "" Then
                    If Not ExpectsDll Then Continue For   ' 纯 Java 绑定解不出 DLL 属正常
                    AnyUnknown = True
                    Rank = 1
                    Details.Add($"{Nm} → {BadReason}，无法确认")
                ElseIf Ver = "" Then
                    Continue For                          ' 非声明为 native 的条目，读不到属正常
                Else
                    AnyResolved = True
                    If M2sCompareVersion(Ver, M2sSafeFreeTypeVersion) < 0 Then
                        AnyUnsafe = True
                        Rank = 2
                        Details.Add($"{Nm} → 未修复（dll={Ver}）")
                    Else
                        Rank = 0
                        Details.Add($"{Nm} → 已修复（dll={Ver}）")
                    End If
                End If

                ' 顶层字段绑定到决定整体状态的那一条：Unsafe(2) > Unknown(1) > Safe(0)
                If Rank > KeyRank Then
                    KeyRank = Rank
                    A.Coordinate = Nm
                    A.NativesJar = E.LocalPath
                    A.DllVersion = Ver
                End If
            Next

            If Valid = 0 Then
                A.State = M2sLibState.Unknown
                A.Message = "支持库列表中没有可识别的条目，无法判定"
                Return A
            End If
            If Not AnyResolved AndAlso Not AnyUnknown Then
                A.State = M2sLibState.Unknown
                A.Message = "没有找到可读取的 lwjgl-freetype 原生库，无法判定"
                Return A
            End If

            ' Unsafe > Unknown > Safe
            If AnyUnsafe Then
                A.State = M2sLibState.Unsafe
            ElseIf AnyUnknown Then
                A.State = M2sLibState.Unknown
            Else
                A.State = M2sLibState.Safe
            End If
            A.Message = String.Join("；", Details.ToArray())
        Catch Ex As Exception
            A.State = M2sLibState.Unknown
            A.Message = "解析支持库列表失败：" & EvtDetail(Ex)
        End Try
        Return A
    End Function

    ''' <summary>该条目是否声明了 Windows natives（此时真正被加载的是 classifier 里的 dll）。</summary>
    Private Function M2sHasWindowsNatives(Entry As Newtonsoft.Json.Linq.JObject) As Boolean
        Dim NativesObj As Newtonsoft.Json.Linq.JObject =
            TryCast(Entry.Item("natives"), Newtonsoft.Json.Linq.JObject)
        If NativesObj Is Nothing Then Return False
        Return NativesObj.Item("windows") IsNot Nothing
    End Function

    ''' <summary>评估单条 freetype 依赖。没有本地文件或读不出版本时返回 Unknown。</summary>
    Private Function M2sEvaluateFreetypeEntry(Entry As Newtonsoft.Json.Linq.JObject, LibrariesRoot As String,
                                              Arch As String, ByRef Coord As String, ByRef JarPath As String,
                                              ByRef DllVer As String) As M2sLibState
        Coord = Entry.Item("name").ToString()

        ' 与 PCL 一致：有 natives.windows 时走 classifier，否则走主 artifact
        Dim NativeName As String = Nothing
        Dim NativesObj As Newtonsoft.Json.Linq.JObject = TryCast(Entry.Item("natives"), Newtonsoft.Json.Linq.JObject)
        If NativesObj IsNot Nothing Then
            Dim WinName As Newtonsoft.Json.Linq.JToken = NativesObj.Item("windows")
            If WinName IsNot Nothing Then NativeName = WinName.ToString()
        End If

        Dim RelPath As String = Nothing
        Dim Downloads As Newtonsoft.Json.Linq.JToken = Entry.Item("downloads")
        If Downloads IsNot Nothing Then
            If NativeName IsNot Nothing Then
                Dim Cls As Newtonsoft.Json.Linq.JToken = Downloads.Item("classifiers")
                Dim Node As Newtonsoft.Json.Linq.JToken = Nothing
                If Cls IsNot Nothing Then Node = Cls.Item(NativeName)

                ' 对齐 PCL ModMinecraft.vb:1698-1726：它在 Try 里读 path/size/sha1，
                ' 任一缺失就抛异常并回退到 Maven 路径。若这里只看 path，就会读到另一个产物。
                If Node IsNot Nothing Then
                    If Node.Item("path") Is Nothing OrElse Node.Item("size") Is Nothing OrElse Node.Item("sha1") Is Nothing Then
                        Node = Nothing
                    End If
                End If

                If Node IsNot Nothing Then
                    RelPath = Node.Item("path").ToString()
                Else
                    ' PCL 的兜底按 OS 位数展开 ${arch}（64/32），与 JVM 架构参数无关
                    Dim ExpandedName As String = NativeName.Replace("${arch}", If(Environment.Is64BitOperatingSystem, "64", "32"))
                    RelPath = M2sMavenNativePath(Coord, ExpandedName)
                End If
            Else
                Dim Art As Newtonsoft.Json.Linq.JToken = Downloads.Item("artifact")
                If Art IsNot Nothing Then
                    ' 对齐 ModMinecraft.vb:1679-1690：
                    '   .Size  = Val(("size").ToString)  → 缺 size 抛异常 → catch 走 McLibGet
                    '   .SHA1  = ("sha1")?.ToString       → 可空，缺 sha1 不影响
                    '   .LocalPath = If(("path") Is Nothing, McLibGet, path)
                    If Art.Item("size") Is Nothing OrElse Art.Item("path") Is Nothing Then
                        RelPath = M2sMcLibPath(Coord)
                    Else
                        RelPath = Art.Item("path").ToString()
                    End If
                End If
            End If
        End If

        ' 没有本地路径就无法确认，直接 Unknown；坐标里的 -mojang- 只作线索，不作结论
        If LibrariesRoot = "" OrElse RelPath Is Nothing Then Return M2sLibState.Unknown
        Dim Full As String = M2sSafeCombine(LibrariesRoot, RelPath)
        If Full Is Nothing OrElse Not File.Exists(Full) Then Return M2sLibState.Unknown

        JarPath = Full
        Dim Ver As String = M2sReadFreetypeDllVersion(Full, Arch)
        If Ver = "" Then Return M2sLibState.Unknown
        DllVer = Ver

        If M2sCompareVersion(Ver, M2sSafeFreeTypeVersion) >= 0 Then Return M2sLibState.Safe
        Return M2sLibState.Unsafe
    End Function

    ''' <summary>
    ''' 规则检查。目标是与 ModMinecraft.McJsonRuleCheck 观感一致，但**方向必须保守**：
    ''' 凡是本模块无法确定启动器会怎么判的条件，一律不排除该条目，让它进入后续版本评估，
    ''' 最终得到 Unsafe 或 Unknown。否则 disallow 过度生效会把实际会加载的旧库排除掉，
    ''' 进而误报"不受影响"。
    ''' </summary>
    ''' <param name="Malformed">遇到无法解析的规则（如缺 action）时置 True，由调用方降级为 Unknown。</param>
    Private Function M2sRuleAllows(RuleToken As Newtonsoft.Json.Linq.JToken, ByRef Malformed As Boolean) As Boolean
        If RuleToken Is Nothing Then Return True
        ' PCL 在 ModMinecraft.vb:1660-1663 先删掉值为 null 的属性，再对 Nothing 调
        ' McJsonRuleCheck，后者返回 True（放行）。这里必须显式处理，否则会被当成"空规则数组"
        ' 从而 Required=False，把条目错误排除掉。
        If RuleToken.Type = Newtonsoft.Json.Linq.JTokenType.Null Then Return True
        If RuleToken.Type <> Newtonsoft.Json.Linq.JTokenType.Array Then
            Malformed = True
            Return True
        End If

        Dim Required As Boolean = False
        For Each Rule As Newtonsoft.Json.Linq.JToken In RuleToken
            If Rule Is Nothing Then
                Malformed = True
                Continue For
            End If

            Dim ActionToken As Newtonsoft.Json.Linq.JToken = Rule.Item("action")
            If ActionToken Is Nothing Then
                ' PCL 在这里会抛 NullReferenceException；这种清单本身是坏的，交给 Unknown
                Malformed = True
                Continue For
            End If

            Dim IsRightRule As Boolean = True

            Dim OsToken As Newtonsoft.Json.Linq.JToken = Rule.Item("os")
            If OsToken IsNot Nothing Then
                Dim OsNameToken As Newtonsoft.Json.Linq.JToken = OsToken.Item("name")
                If OsNameToken IsNot Nothing Then
                    Dim OsName As String = OsNameToken.ToString()
                    If OsName = "unknown" Then
                        ' 通过
                    ElseIf OsName = "windows" Then
                        Dim VerToken As Newtonsoft.Json.Linq.JToken = OsToken.Item("version")
                        If VerToken IsNot Nothing Then
                            IsRightRule = IsRightRule AndAlso M2sRegexMatch(VerToken.ToString(), My.Computer.Info.OSVersion)
                        End If
                    Else
                        IsRightRule = False
                    End If
                End If

                Dim ArchToken As Newtonsoft.Json.Linq.JToken = OsToken.Item("arch")
                If ArchToken IsNot Nothing Then
                    Dim ArchStr As String = ArchToken.ToString()
                    ' PCL 写的是 JToken.Contains("arm")，是后期绑定调用，跨工程设置行为不一致。
                    ' 只有能确定不匹配（x86）时才排除；arm 条件无法确定，保留条目交由评估阶段定论。
                    If ArchStr = "x86" Then IsRightRule = False
                End If
            End If

            Dim FeaturesToken As Newtonsoft.Json.Linq.JToken = Rule.Item("features")
            If FeaturesToken IsNot Nothing Then
                IsRightRule = IsRightRule AndAlso FeaturesToken.Item("is_demo_user") Is Nothing
                Dim FeaturesObj As Newtonsoft.Json.Linq.JObject = TryCast(FeaturesToken, Newtonsoft.Json.Linq.JObject)
                If FeaturesObj IsNot Nothing Then
                    For Each Prop As Newtonsoft.Json.Linq.JProperty In FeaturesObj.Properties()
                        If Prop.Name.IndexOf("quick_play", StringComparison.Ordinal) >= 0 Then IsRightRule = False
                    Next
                End If
            End If

            If ActionToken.ToString() = "allow" Then
                If IsRightRule Then Required = True
            Else
                If IsRightRule Then Required = False
            End If
        Next
        Return Required
    End Function

    Private Function M2sRegexMatch(Pattern As String, Input As String) As Boolean
        Try
            Return System.Text.RegularExpressions.Regex.IsMatch(Input, Pattern)
        Catch
            Return False
        End Try
    End Function

    ''' <summary>从 lwjgl-freetype 的 natives jar 中读取指定架构 freetype.dll 的文件版本。</summary>
    Public Function M2sReadFreetypeDllVersion(NativesJarPath As String, Optional Arch As String = "x64") As String
        Dim TmpDll As String = Nothing
        Dim ArchTag As String = If(Arch = "arm64", "/arm64/", "/x64/")
        Try
            TmpDll = IO.Path.Combine(IO.Path.GetTempPath(), "PCL_M2sProbe_" & Guid.NewGuid().ToString("N") & ".dll")
            Dim Extracted = False
            Using Zs As Stream = File.OpenRead(NativesJarPath)
                Using Za As New ZipArchive(Zs, ZipArchiveMode.Read)
                    For Each E In Za.Entries
                        If Not E.FullName.EndsWith("freetype.dll", StringComparison.OrdinalIgnoreCase) Then Continue For
                        If E.FullName.IndexOf(ArchTag, StringComparison.OrdinalIgnoreCase) < 0 Then Continue For
                        If E.Length <= 0 OrElse E.Length > BudgetMaxEntryBytes Then Return ""
                        Using S As Stream = E.Open()
                            Using Fs As New FileStream(TmpDll, FileMode.Create, FileAccess.Write)
                                S.CopyTo(Fs)
                            End Using
                        End Using
                        Extracted = True
                        Exit For
                    Next
                End Using
            End Using
            If Not Extracted Then Return ""
            Dim Vi = System.Diagnostics.FileVersionInfo.GetVersionInfo(TmpDll)
            Return If(Vi.FileVersion, "")
        Catch
            Return ""
        Finally
            If TmpDll IsNot Nothing Then
                Try
                    If File.Exists(TmpDll) Then File.Delete(TmpDll)
                Catch
                End Try
            End If
        End Try
    End Function

    ' ========================================================================
    '  底层解析
    ' ========================================================================

    Private Function M2sIsFontName(Name As String) As Boolean
        Dim N = Name.ToLowerInvariant()
        Return N.EndsWith(".ttf") OrElse N.EndsWith(".otf") OrElse N.EndsWith(".ttc") OrElse N.EndsWith(".otc")
    End Function

    ''' <summary>把相对路径安全地拼到库根目录下；越界或绝对路径返回 Nothing。</summary>
    Private Function M2sSafeCombine(Root As String, RelPath As String) As String
        Try
            If IO.Path.IsPathRooted(RelPath) Then Return Nothing
            Dim Full = IO.Path.GetFullPath(IO.Path.Combine(Root, RelPath.Replace("/"c, "\"c)))
            Dim RootFull = IO.Path.GetFullPath(Root)
            If Not RootFull.EndsWith("\"c) Then RootFull &= "\"
            If Not Full.StartsWith(RootFull, StringComparison.OrdinalIgnoreCase) Then Return Nothing
            Return Full
        Catch
            Return Nothing
        End Try
    End Function

    Private Function M2sReadTables(Data As Byte()) As Dictionary(Of String, Byte())
        Dim Off = 0
        Dim Sig As UInteger = M2sU32(Data, 0)
        If Sig = &H74746366UI Then                 ' 'ttcf'，取第一个 face
            Off = CInt(M2sU32(Data, 12))
            If Off < 0 OrElse Off + 12 > Data.Length Then Throw New InvalidDataException("TTC 头部偏移越界")
            Sig = M2sU32(Data, Off)
        End If
        If Not (Sig = &H10000UI OrElse Sig = &H74727565UI OrElse Sig = &H4F54544FUI OrElse Sig = &H74797031UI) Then
            Throw New InvalidDataException($"不是 sfnt 字体（signature=0x{Sig:X8}）")
        End If

        Dim Num = M2sU16(Data, Off + 4)
        If Num <= 0 OrElse Num > 512 Then Throw New InvalidDataException($"表目录数量异常（{Num}）")
        If Off + 12 + Num * 16 > Data.Length Then Throw New InvalidDataException("表目录超出文件范围")

        Dim Result As New Dictionary(Of String, Byte())(StringComparer.Ordinal)
        For I = 0 To Num - 1
            Dim P = Off + 12 + I * 16
            Dim T = New String(New Char() {ChrW(Data(P)), ChrW(Data(P + 1)), ChrW(Data(P + 2)), ChrW(Data(P + 3))})
            Dim TOff = M2sU32(Data, P + 8)
            Dim TLen = M2sU32(Data, P + 12)
            If TOff > Data.Length OrElse TLen > Data.Length OrElse TOff + TLen > Data.Length Then Continue For
            Dim Buf(CInt(TLen) - 1) As Byte
            If TLen > 0 Then Buffer.BlockCopy(Data, CInt(TOff), Buf, 0, CInt(TLen))
            Result(T) = Buf
        Next
        Return Result
    End Function

    ''' <summary>统计 glyf 内每个字形的指令字节，简单字形与复合字形都要走到。</summary>
    Private Sub M2sScanGlyfInstructions(Data As Byte(), Tables As Dictionary(Of String, Byte()),
                                        ByRef F As M2sFontFinding, ByRef Hist As Dictionary(Of Byte, Integer))
        Dim Loca As Byte() = Nothing, Glyf As Byte() = Nothing, Head As Byte() = Nothing
        If Not (Tables.TryGetValue("loca", Loca) AndAlso Tables.TryGetValue("glyf", Glyf) AndAlso
                Tables.TryGetValue("head", Head)) Then Return
        If Head.Length < 52 Then Return

        Dim Num = F.NumGlyphs
        If Num <= 0 Then Return

        ' head.indexToLocFormat @50 为大端 int16；短格式存的是 offset/2，必须乘 2 还原
        Dim LongFmt = ((CInt(Head(50)) << 8) Or CInt(Head(51))) = 1
        Dim Terminator As Long = If(LongFmt, 4, 2) * (Num + 1)
        If Loca.Length < Terminator Then Return

        Dim Offs(Num) As Long
        For I = 0 To Num
            If LongFmt Then
                Offs(I) = M2sU32(Loca, 4 * I)
            Else
                Offs(I) = CLng(M2sU16(Loca, 2 * I)) * 2L
            End If
        Next

        For Gi = 0 To Num - 1
            Dim S = Offs(Gi), E = Offs(Gi + 1)
            If S < 0 OrElse E <= S OrElse E > Glyf.Length Then Continue For
            Dim GLen = CInt(E - S)
            Dim P0 = CInt(S)
            If P0 + 10 > Glyf.Length Then Continue For

            Dim NCont = CInt(M2sI16(Glyf, P0))
            If NCont = 0 Then Continue For

            If NCont > 0 Then
                ' 简单字形：bbox 占 2..9，endPts 从 10 开始
                Dim P = P0 + 10 + NCont * 2
                If P + 2 > P0 + GLen Then Continue For
                Dim ILen = M2sU16(Glyf, P)
                M2sCountGlyphCode(Glyf, P + 2, ILen, P0 + GLen, F, Hist, False)
            Else
                ' 复合字形：遍历组件，看 WE_HAVE_INSTRUCTIONS
                Dim P = P0 + 10
                Dim Flags = 0
                Dim Guard = 0
                Do
                    Guard += 1
                    If Guard > 64 Then Exit Do
                    If P + 4 > P0 + GLen Then Exit Do
                    Flags = M2sU16(Glyf, P)
                    P += 4
                    P += If((Flags And &H1) <> 0, 4, 2)          ' ARG_1_AND_2_ARE_WORDS
                    If (Flags And &H8) <> 0 Then
                        P += 2                                    ' WE_HAVE_A_SCALE
                    ElseIf (Flags And &H40) <> 0 Then
                        P += 4                                    ' WE_HAVE_AN_X_AND_Y_SCALE
                    ElseIf (Flags And &H80) <> 0 Then
                        P += 8                                    ' WE_HAVE_A_TWO_BY_TWO
                    End If
                    If (Flags And &H20) = 0 Then Exit Do          ' MORE_COMPONENTS
                Loop

                If (Flags And &H100) <> 0 AndAlso P + 2 <= P0 + GLen Then
                    Dim ILen = M2sU16(Glyf, P)
                    If M2sCountGlyphCode(Glyf, P + 2, ILen, P0 + GLen, F, Hist, True) Then
                        F.CompositeWithInstructions += 1
                    End If
                End If
            End If
        Next
    End Sub

    ''' <summary>读出一段字形指令并计入统计。返回是否真的取到了指令。</summary>
    Private Function M2sCountGlyphCode(Buf As Byte(), Start As Integer, Len As Integer, Limit As Integer,
                                       ByRef F As M2sFontFinding, ByRef Hist As Dictionary(Of Byte, Integer),
                                       IsComposite As Boolean) As Boolean
        If Start < 0 OrElse Len <= 0 OrElse Start >= Buf.Length Then Return False
        If Start + Len > Limit Then Len = Limit - Start
        If Len <= 0 Then Return False
        Dim Code(Len - 1) As Byte
        Buffer.BlockCopy(Buf, Start, Code, 0, Len)
        F.GlyphsWithInstructions += 1
        F.GlyfInstructionBytes += Len
        M2sMergeHistogram(Hist, M2sOpcodeHistogram(Code))
        Return True
    End Function

    Private Function M2sOpcodeHistogram(Code As Byte()) As Dictionary(Of Byte, Integer)
        Dim H As New Dictionary(Of Byte, Integer)()
        If Code Is Nothing OrElse Code.Length = 0 Then Return H
        Dim I = 0, N = Code.Length
        While I < N
            Dim Op = Code(I)
            If Not H.ContainsKey(Op) Then H(Op) = 0
            H(Op) += 1
            Select Case True
                Case Op = OpNPUSHB
                    If I + 1 >= N Then Exit While
                    I += 2 + Code(I + 1)
                Case Op = OpNPUSHW
                    If I + 1 >= N Then Exit While
                    I += 2 + Code(I + 1) * 2
                Case Op >= OpPUSHB AndAlso Op <= OpPUSHB + 7
                    I += 1 + (Op - OpPUSHB + 1)
                Case Op >= OpPUSHW AndAlso Op <= OpPUSHW + 7
                    I += 1 + (Op - OpPUSHW + 1) * 2
                Case Else
                    I += 1
            End Select
        End While
        Return H
    End Function

    Private Function M2sHistHas(H As Dictionary(Of Byte, Integer), Op As Byte) As Boolean
        Return H.ContainsKey(Op) AndAlso H(Op) > 0
    End Function

    Private Sub M2sMergeHistogram(Target As Dictionary(Of Byte, Integer), Source As Dictionary(Of Byte, Integer))
        If Target Is Nothing OrElse Source Is Nothing Then Return
        For Each Kv In Source
            If Target.ContainsKey(Kv.Key) Then Target(Kv.Key) += Kv.Value Else Target(Kv.Key) = Kv.Value
        Next
    End Sub

    Private Function M2sU16(B As Byte(), Off As Integer) As Integer
        If Off < 0 OrElse Off + 2 > B.Length Then Return 0
        Return (CInt(B(Off)) << 8) Or CInt(B(Off + 1))
    End Function

    Private Function M2sI16(B As Byte(), Off As Integer) As Short
        If Off < 0 OrElse Off + 2 > B.Length Then Return 0
        Dim V As Integer = (CInt(B(Off)) << 8) Or CInt(B(Off + 1))
        If V >= 32768 Then V -= 65536      ' 显式回绕，避免 CShort 溢出抛异常
        Return CShort(V)
    End Function

    Private Function M2sU32(B As Byte(), Off As Integer) As UInteger
        If Off < 0 OrElse Off + 4 > B.Length Then Return 0UI
        Return (CUInt(B(Off)) << 24) Or (CUInt(B(Off + 1)) << 16) Or (CUInt(B(Off + 2)) << 8) Or CUInt(B(Off + 3))
    End Function

    Private Function EvtDetail(Ex As Exception) As String
        Return $"{Ex.GetType().Name}: {Ex.Message}"
    End Function

    ''' <summary>比较形如 "2.15.0" 的版本串，返回 -1 / 0 / 1。</summary>
    Private Function M2sCompareVersion(A As String, B As String) As Integer
        Dim Pa = A.Split("."c), Pb = B.Split("."c)
        For I = 0 To Math.Max(Pa.Length, Pb.Length) - 1
            Dim Va = If(I < Pa.Length, Val(Pa(I)), 0)
            Dim Vb = If(I < Pb.Length, Val(Pb(I)), 0)
            If Va <> Vb Then Return Va.CompareTo(Vb)
        Next
        Return 0
    End Function

End Module
