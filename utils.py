from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime, timedelta
import os
import traceback
import time
import platform


def utc_to_local(utc_datetime):
    """将UTC时间转换为本地时间"""
    # 转换为本地时间
    return utc_datetime + timedelta(hours=8)


def format_local_time(dt):
    """格式化本地时间为24小时制字符串"""
    local_dt = utc_to_local(dt)
    return local_dt.strftime('%Y-%m-%d %H:%M:%S')


def get_local_datetime():
    """获取当前本地时间"""
    return utc_to_local(datetime.utcnow())

def generate_pdf_report(scan_results, user_id, report_title=None):
    """使用ReportLab生成PDF报告（修复中文显示问题）"""
    local_time = get_local_datetime()
    try:
        if not report_title:
            report_title = f"端口扫描检测报告 - {local_time.strftime('%Y-%m-%d %H:%M:%S')}"

        # 创建内存中的PDF文件
        from io import BytesIO
        buffer = BytesIO()

        # 创建文档
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )

        # 获取支持中文的样式
        styles = get_chinese_styles()

        # 文档内容
        story = []

        # 标题 - 使用自定义样式
        story.append(Paragraph(report_title, styles['CustomTitle']))
        story.append(Spacer(1, 20))

        # 报告信息
        report_info = [
            ['报告生成时间:', local_time.strftime('%Y-%m-%d %H:%M:%S')],
            ['报告生成人:', f'用户ID: {user_id}'],
            ['报告类型:', '端口扫描检测报告'],
            ['总扫描结果数:', str(len(scan_results))]
        ]

        info_table = Table(report_info, colWidths=[150, 300])
        info_table.setStyle(get_table_style('header'))
        story.append(info_table)
        story.append(Spacer(1, 30))

        # 为每个扫描结果生成内容
        for i, result in enumerate(scan_results, 1):
            # 扫描结果标题
            story.append(Paragraph(f"扫描结果 #{i}: {result.target.target_ip}", styles['CustomHeading1']))

            # 扫描详细信息
            open_ports = []
            closed_ports = []

            if result.open_ports:
                try:
                    # 处理不同的端口格式
                    if isinstance(result.open_ports, str):
                        if result.open_ports.startswith('[') and result.open_ports.endswith(']'):
                            open_ports = eval(result.open_ports)
                        else:
                            open_ports = [int(p) for p in result.open_ports.split(',') if p.strip().isdigit()]
                    elif isinstance(result.open_ports, list):
                        open_ports = result.open_ports
                    else:
                        open_ports = []
                except Exception as e:
                    print(f"解析开放端口失败: {str(e)}")
                    open_ports = []

            if result.closed_ports:
                try:
                    # 处理不同的端口格式
                    if isinstance(result.closed_ports, str):
                        if result.closed_ports.startswith('[') and result.closed_ports.endswith(']'):
                            closed_ports = eval(result.closed_ports)
                        else:
                            closed_ports = [int(p) for p in result.closed_ports.split(',') if p.strip().isdigit()]
                    elif isinstance(result.closed_ports, list):
                        closed_ports = result.closed_ports
                    else:
                        closed_ports = []
                except Exception as e:
                    print(f"解析关闭端口失败: {str(e)}")
                    closed_ports = []

            scan_details = [
                ['目标IP', result.target.target_ip],
                ['目标名称', result.target.target_name or '未命名'],
                ['扫描时间', local_time.strftime('%Y-%m-%d %H:%M:%S')],
                ['扫描类型', result.scan_type],
                ['端口范围', result.port_range],
                ['开放端口数量', str(len(open_ports))],
                ['关闭端口数量', str(len(closed_ports))],
                ['扫描耗时', f"{result.scan_duration:.2f} 秒"],
                ['状态', result.status]
            ]

            details_table = Table(scan_details, colWidths=[120, 300])
            details_table.setStyle(get_table_style('details'))
            story.append(details_table)
            story.append(Spacer(1, 20))

            # 开放端口列表
            if open_ports:
                story.append(Paragraph("开放端口列表", styles['CustomHeading1']))

                port_data = [['端口号', '服务名称', '状态']]
                for port in open_ports[:50]:  # 只显示前50个
                    service = get_service_name(port)
                    port_data.append([str(port), service, '开放'])

                if len(open_ports) > 50:
                    port_data.append(['...', '...', f'共 {len(open_ports)} 个开放端口'])

                port_table = Table(port_data, colWidths=[80, 200, 80])
                port_table.setStyle(get_table_style('ports'))
                story.append(port_table)
                story.append(Spacer(1, 15))

            # 添加分页符（如果不是最后一个结果）
            if i < len(scan_results):
                story.append(PageBreak())

        # 页脚
        story.append(Spacer(1, 50))
        story.append(Paragraph("本报告由基于Python的网络端口扫描异常检测系统生成", styles['CustomFooter']))
        story.append(Paragraph(f"© 2026 成都信息工程大学 本科毕业论文设计", styles['CustomFooter']))

        # 生成PDF
        try:
            doc.build(story)
        except Exception as e:
            print(f"构建PDF文档失败: {str(e)}")
            # 尝试简化构建
            story = [Paragraph("PDF生成错误，请重试", styles['CustomNormal'])]
            doc.build(story)

        # 保存到文件
        try:
            reports_dir = os.path.join('reports')
            if not os.path.exists(reports_dir):
                os.makedirs(reports_dir)

            filename = f"report_{user_id}_{local_time.strftime('%Y%m%d_%H%M%S')}.pdf"
            file_path = os.path.join(reports_dir, filename)

            with open(file_path, 'wb') as f:
                f.write(buffer.getvalue())

            buffer.close()

            return {
                'success': True,
                'file_path': file_path,
                'filename': filename,
                'size': os.path.getsize(file_path)
            }
        except Exception as e:
            error_msg = f"保存PDF文件失败: {str(e)}"
            print(error_msg)
            traceback.print_exc()
            return {
                'success': False,
                'error': error_msg
            }

    except Exception as e:
        error_msg = f"生成PDF报告时发生错误: {str(e)}"
        print(error_msg)
        traceback.print_exc()
        return {
            'success': False,
            'error': error_msg
        }


def get_chinese_styles():
    """获取支持中文的样式表"""
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib import colors

    styles = getSampleStyleSheet()

    # 注册中文字体
    register_chinese_fonts()

    # 定义样式名称
    style_names = ['CustomTitle', 'CustomHeading1', 'CustomNormal', 'CustomFooter']

    # 移除已存在的同名样式
    for name in style_names:
        if name in styles.byName:
            del styles.byName[name]

    # 添加支持中文的样式
    styles.add(ParagraphStyle(
        name='CustomTitle',
        fontSize=18,
        alignment=TA_CENTER,
        spaceAfter=30,
        textColor=colors.HexColor('#2c3e50'),
        fontName=get_chinese_font_name()
    ))
    styles.add(ParagraphStyle(
        name='CustomHeading1',
        fontSize=16,
        alignment=TA_LEFT,
        spaceBefore=20,
        spaceAfter=10,
        textColor=colors.HexColor('#2c3e50'),
        fontName=get_chinese_font_name()
    ))
    styles.add(ParagraphStyle(
        name='CustomNormal',
        fontSize=11,
        alignment=TA_LEFT,
        spaceAfter=6,
        fontName=get_chinese_font_name()
    ))
    styles.add(ParagraphStyle(
        name='CustomFooter',
        fontSize=9,
        alignment=TA_CENTER,
        textColor=colors.grey,
        fontName=get_chinese_font_name()
    ))

    return styles


def register_chinese_fonts():
    """注册中文字体"""
    try:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        # 获取系统字体路径
        font_path = get_system_font_path()

        if font_path and os.path.exists(font_path):
            # 注册中文字体
            pdfmetrics.registerFont(TTFont('SimSun', font_path))
            print(f"成功注册中文字体: {font_path}")
        else:
            print("未找到系统中文字体，使用默认字体")
    except Exception as e:
        print(f"注册中文字体失败: {str(e)}")
        print("将使用默认字体，可能无法正确显示中文")


def get_system_font_path():
    """获取系统中文字体路径"""
    system = platform.system().lower()

    if system == 'windows':
        # Windows 系统字体路径
        font_paths = [
            'C:/Windows/Fonts/simsun.ttc',  # 宋体
            'C:/Windows/Fonts/msyh.ttc',  # 微软雅黑
            'C:/Windows/Fonts/simhei.ttf',  # 黑体
        ]
        for path in font_paths:
            if os.path.exists(path):
                return path
        return None

    elif system == 'darwin' or system == 'mac':  # macOS
        font_paths = [
            '/System/Library/Fonts/PingFang.ttc',
            '/System/Library/Fonts/STHeiti Medium.ttc',
            '/Library/Fonts/Microsoft/SimSun.ttf'
        ]
        for path in font_paths:
            if os.path.exists(path):
                return path
        return None

    elif system == 'linux':
        font_paths = [
            '/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf',
            '/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc',
            '/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc'
        ]
        for path in font_paths:
            if os.path.exists(path):
                return path
        return None

    return None


def get_chinese_font_name():
    """获取中文字体名称"""
    try:
        from reportlab.pdfbase import pdfmetrics

        # 检查已注册的字体
        registered_fonts = pdfmetrics.getRegisteredFontNames()

        # 优先使用已注册的中文字体
        chinese_fonts = ['SimSun', 'MicrosoftYaHei', 'STHeiti', 'Heiti TC', 'Heiti SC', 'PingFang']
        for font in chinese_fonts:
            if font in registered_fonts:
                return font

        # 如果没有注册中文字体，尝试使用默认字体
        default_fonts = ['SimSun', 'Hei', 'STSong', 'STHeiti', 'MSung']
        for font in default_fonts:
            if font in pdfmetrics.standardFonts:
                return font

        # 最后使用支持Unicode的字体
        return 'Helvetica'  # ReportLab默认字体，部分支持Unicode

    except Exception as e:
        print(f"获取字体名称失败: {str(e)}")
        return 'Helvetica'


def get_table_style(style_type='default'):
    """获取表格样式"""
    from reportlab.lib import colors

    if style_type == 'header':
        return TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), get_chinese_font_name()),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#ddd')),
            ('FONTNAME', (0, 1), (-1, -1), get_chinese_font_name()),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
        ])

    elif style_type == 'details':
        return TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), get_chinese_font_name()),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#ddd')),
            ('FONTNAME', (0, 1), (-1, -1), get_chinese_font_name()),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
        ])

    elif style_type == 'ports':
        return TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#27ae60')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), get_chinese_font_name()),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#ddd')),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#d4edda')),
            ('TEXTCOLOR', (0, 1), (-1, -1), colors.HexColor('#155724')),
            ('FONTNAME', (0, 1), (-1, -1), get_chinese_font_name()),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
        ])

    else:
        return TableStyle([
            ('FONTNAME', (0, 0), (-1, -1), get_chinese_font_name()),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#ddd')),
        ])


def get_service_name(port):
    """获取端口对应的服务名称"""
    service_map = {
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        6379: 'Redis',
        8080: 'HTTP-Proxy'
    }
    return service_map.get(port, 'Unknown')


def detect_anomalous_behavior(ip_address, port_requests):
    """检测异常行为"""
    if len(port_requests) > 50:
        return {
            'alert': True,
            'level': 'high',
            'message': f'检测到对 {ip_address} 的异常端口扫描行为'
        }

    return {
        'alert': False,
        'level': 'normal',
        'message': '正常行为'
    }