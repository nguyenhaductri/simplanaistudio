package vn.fpoly.simplain.interceptor;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import vn.fpoly.simplain.controller.NhanVienController;
import vn.fpoly.simplain.dto.XacThucNhanVienResponse;
import vn.fpoly.simplain.enums.ChucNangHeThong;
import vn.fpoly.simplain.service.NhanVienService;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * Interceptor kiểm tra phân quyền động (Dynamic RBAC) trên toàn bộ đường dẫn /admin/**.
 * Cho phép các vai trò hiện có (ADMIN, CSKH, BAN_HANG) cũng như các vai trò tương lai
 * được kiểm soát quyền truy cập chặt chẽ theo danh mục chức năng.
 */
@Component
public class PhanQuyenAdminInterceptor implements HandlerInterceptor {

    private final NhanVienService nhanVienService;

    /**
     * Bật/tắt cơ chế "bắt buộc đăng nhập" cho khu vực /admin/**.
     * Mặc định bật (true). Các bài test MockMvc gọi thẳng /admin/** mà không gửi cookie JWT
     * nên được tắt qua system property trong pom.xml (surefire).
     */
    private final boolean yeuCauDangNhap;

    @Autowired
    public PhanQuyenAdminInterceptor(NhanVienService nhanVienService,
                                     @Value("${simplain.admin.yeu-cau-dang-nhap:true}") boolean yeuCauDangNhap) {
        this.nhanVienService = nhanVienService;
        this.yeuCauDangNhap = yeuCauDangNhap;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        String uri = request.getRequestURI();

        // Bỏ tiền tố context path (nếu có) để so khớp đường dẫn ổn định khi triển khai dưới context khác
        String contextPath = request.getContextPath();
        if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
            uri = uri.substring(contextPath.length());
        }

        // 1. Ngoại lệ: Cho phép màn hình đăng nhập, đăng xuất, quên mật khẩu, cập nhật tài khoản cá nhân và tài nguyên tĩnh
        if (uri.equals("/admin/dang-nhap") || uri.equals("/admin/dang-xuat") || uri.startsWith("/admin/quen-mat-khau") 
                || uri.startsWith("/admin/api/tai-khoan") || uri.startsWith("/admin/tai-khoan")
                || uri.startsWith("/uploads/") || uri.startsWith("/admin/api/public")) {
            return true;
        }

        // 2. Lấy thông tin nhân viên đăng nhập hiện tại từ Session hoặc Cookie JWT
        XacThucNhanVienResponse nhanVien = layNhanVienHienTai(request);
        if (nhanVien == null) {
            if (!yeuCauDangNhap) {
                // Chế độ test (MockMvc không gửi cookie JWT): giữ hành vi cũ
                return true;
            }
            // Chưa đăng nhập: chặn và đưa người dùng về trang đăng nhập quản trị
            return chuyenVeTrangDangNhap(request, response);
        }

        // 3. Xác định quyền yêu cầu cho URI hiện tại
        String quyenYeuCau = xacDinhQuyenYeuCau(uri);
        if (quyenYeuCau == null) {
            // Không yêu cầu quyền đặc biệt hoặc nằm ngoài catalog
            return true;
        }

        // 4. Kiểm tra quyền hạn
        Set<String> quyenSet = layTapQuyen(nhanVien);

        // Quản trị viên ADMIN hoặc có quyền ALL luôn được toàn quyền
        if (quyenSet.contains("ALL") || "ADMIN".equalsIgnoreCase(nhanVien.getMaVaiTro())) {
            return true;
        }

        // Kiểm tra quyền cụ thể của module
        if (quyenSet.contains(quyenYeuCau)) {
            return true;
        }

        // 5. Từ chối truy cập (Bị chặn do không đủ quyền)
        if (laYeuCauAjax(request)) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write("{\"trangThai\":403,\"thongBao\":\"Tài khoản của bạn không có quyền truy cập chức năng [" + quyenYeuCau + "]\"}");
            return false;
        }

        // Chuyển hướng về Dashboard với thông báo cảnh báo
        String thongBao = URLEncoder.encode("Tài khoản quyền [" + nhanVien.getTenVaiTro() + "] không có quyền truy cập module này!", StandardCharsets.UTF_8);
        response.sendRedirect("/admin/dashboard?tuChoiQuyen=" + thongBao);
        return false;
    }

    /**
     * Chưa đăng nhập mà truy cập chức năng quản trị: đưa về trang đăng nhập CMS.
     * Với các lời gọi AJAX/fetch thì trả về 401 JSON kèm đường dẫn chuyển hướng
     * (không redirect để JavaScript không nhận nhầm HTML của trang đăng nhập).
     */
    private boolean chuyenVeTrangDangNhap(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String contextPath = request.getContextPath();
        String uri = request.getRequestURI();
        if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
            uri = uri.substring(contextPath.length());
        }

        // Ghi nhớ đúng chức năng người dùng đang mở để sau khi đăng nhập quay lại chính trang đó
        String queryString = request.getQueryString();
        String duongDanYeuCau = uri + (queryString == null || queryString.isBlank() ? "" : "?" + queryString);
        String trangDangNhap = contextPath + "/admin/dang-nhap?redirect="
                + URLEncoder.encode(duongDanYeuCau, StandardCharsets.UTF_8);

        if (laYeuCauAjax(request)) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write("{\"trangThai\":401,\"thongBao\":\"Vui lòng đăng nhập quyền quản trị để tiếp tục\",\"chuyenHuong\":\"" + trangDangNhap + "\"}");
            return false;
        }

        response.sendRedirect(trangDangNhap);
        return false;
    }

    private boolean laYeuCauAjax(HttpServletRequest request) {
        return "XMLHttpRequest".equalsIgnoreCase(request.getHeader("X-Requested-With"))
                || (request.getHeader("Accept") != null && request.getHeader("Accept").contains("application/json"));
    }

    public static String xacDinhQuyenYeuCau(String uri) {
        if (uri == null) return null;
        if (uri.startsWith("/admin/san-pham")
                || uri.startsWith("/admin/danh-muc")
                || uri.startsWith("/admin/bien-the")
                || uri.startsWith("/admin/bo-suu-tap")
                || uri.startsWith("/admin/mau-sac")
                || uri.startsWith("/admin/kich-thuoc")
                || uri.startsWith("/admin/chat-lieu")
                || uri.startsWith("/admin/form-dang")
                || uri.startsWith("/admin/video-san-pham")
                || uri.startsWith("/admin/danh-gia")) {
            return ChucNangHeThong.SAN_PHAM.getMaQuyen();
        }
        if (uri.startsWith("/admin/ban-hang-tai-quay") || uri.startsWith("/admin/pos")) {
            return ChucNangHeThong.BAN_HANG_POS.getMaQuyen();
        }
        if (uri.startsWith("/admin/don-hang")) {
            return ChucNangHeThong.DON_HANG.getMaQuyen();
        }
        if (uri.startsWith("/admin/doi-tra")) {
            return ChucNangHeThong.DOI_TRA.getMaQuyen();
        }
        if (uri.startsWith("/admin/voucher") || uri.startsWith("/admin/combo") || uri.startsWith("/admin/flash-sale")) {
            return ChucNangHeThong.KHUYEN_MAI.getMaQuyen();
        }
        if (uri.startsWith("/admin/phuong-thuc-thanh-toan") || uri.startsWith("/admin/giao-dich-thanh-toan")) {
            return ChucNangHeThong.THANH_TOAN.getMaQuyen();
        }
        if (uri.startsWith("/admin/noi-dung")) {
            return ChucNangHeThong.NOI_DUNG.getMaQuyen();
        }
        if (uri.startsWith("/admin/khach-hang")) {
            return ChucNangHeThong.KHACH_HANG.getMaQuyen();
        }
        if (uri.startsWith("/admin/nhan-vien") || uri.startsWith("/admin/vai-tro")) {
            return ChucNangHeThong.HE_THONG.getMaQuyen();
        }
        if (uri.startsWith("/admin/dashboard")) {
            return ChucNangHeThong.DASHBOARD.getMaQuyen();
        }
        return null;
    }

    private XacThucNhanVienResponse layNhanVienHienTai(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            Object obj = session.getAttribute("nhanVienHienTai");
            if (obj instanceof XacThucNhanVienResponse) {
                return (XacThucNhanVienResponse) obj;
            }
        }

        String token = null;
        if (request.getCookies() != null) {
            for (Cookie c : request.getCookies()) {
                if (NhanVienController.COOKIE_ADMIN_TOKEN.equals(c.getName())) {
                    token = c.getValue();
                    break;
                }
            }
        }

        if (token != null) {
            try {
                return nhanVienService.layThongTinNhanVienTuToken(token);
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    private Set<String> layTapQuyen(XacThucNhanVienResponse nhanVien) {
        Set<String> set = new HashSet<>();
        if (nhanVien == null) return set;

        if ("ADMIN".equalsIgnoreCase(nhanVien.getMaVaiTro())) {
            set.add("ALL");
            for (ChucNangHeThong cn : ChucNangHeThong.values()) {
                set.add(cn.getMaQuyen());
            }
        } else if (nhanVien.getDanhSachQuyen() != null) {
            set.addAll(nhanVien.getDanhSachQuyen());
        }
        return set;
    }
}
