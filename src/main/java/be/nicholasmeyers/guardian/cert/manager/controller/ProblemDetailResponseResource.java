package be.nicholasmeyers.guardian.cert.manager.controller;

public class ProblemDetailResponseResource {
    private String title;
    private int status;
    private String detail;
    private String instance;

    public ProblemDetailResponseResource(String title, int status, String detail, String instance) {
        this.title = title;
        this.status = status;
        this.detail = detail;
        this.instance = instance;
    }

    public String getTitle() {
        return title;
    }
    public int getStatus() {
        return status;
    }
    public String getDetail() {
        return detail;
    }
    public String getInstance() {
        return instance;
    }
}
